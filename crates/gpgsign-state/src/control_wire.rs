//! Transport-neutral wire validation for the pause-only control profile.
//! These values establish representation and correlation, never peer identity,
//! human presence, authorization, dispatch rights or a durable state change.

use std::collections::BTreeSet;

use gpgsign_contracts::{canonicalize, parse_strict};
use gpgsign_domain::{OperationId, RowVersion, UuidId};
use serde_json::Value;

use crate::{ErrorCode, PauseRequest, Result};

pub const MAX_FRAME_BYTES: usize = 4096;
pub(crate) const MAX_REQUESTS: usize = 64;

pub(crate) fn frame_length(header: [u8; 4]) -> Result<usize> {
    let length = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_FRAME_BYTES).contains(&length) {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    Ok(length)
}

pub(crate) fn decode_body(body: &[u8]) -> Result<Value> {
    if !(1..=MAX_FRAME_BYTES).contains(&body.len()) {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    let value = parse_strict(body).map_err(|_| ErrorCode::InvalidInput)?;
    if !value.is_object() {
        return Err(ErrorCode::InvalidInput.into());
    }
    Ok(value)
}

pub(crate) fn encode_frame(value: &Value) -> Result<Vec<u8>> {
    if !value.is_object() {
        return Err(ErrorCode::InvalidInput.into());
    }
    let body = canonicalize(value)?;
    if !(1..=MAX_FRAME_BYTES).contains(&body.len()) {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub(crate) fn exact_fields(value: &Value, fields: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or(ErrorCode::InvalidInput)?;
    if object.len() != fields.len() || fields.iter().any(|name| !object.contains_key(*name)) {
        return Err(ErrorCode::InvalidInput.into());
    }
    Ok(())
}

pub(crate) fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().ok_or(ErrorCode::InvalidInput.into())
}

pub(crate) fn uuid(value: &Value, name: &str) -> Result<UuidId> {
    UuidId::parse(text(value, name)?).map_err(|_| ErrorCode::InvalidInput.into())
}

fn display_metadata(value: &Value, name: &str) -> Result<()> {
    if !(1..=64).contains(&text(value, name)?.chars().count()) {
        return Err(ErrorCode::InvalidInput.into());
    }
    Ok(())
}

pub(crate) fn request_id(value: &Value) -> Result<UuidId> {
    if value["type"].as_str() != Some("request") {
        return Err(ErrorCode::InvalidInput.into());
    }
    uuid(value, "request_id")
}

pub(crate) fn validate_hello(value: &Value) -> Result<()> {
    exact_fields(
        value,
        &["version", "type", "request_id", "method", "params"],
    )?;
    request_id(value)?;
    if value["version"].as_u64() != Some(1) || value["method"].as_str() != Some("hello") {
        return Err(ErrorCode::InvalidInput.into());
    }
    let params = &value["params"];
    exact_fields(params, &["client_name", "client_version"])?;
    display_metadata(params, "client_name")?;
    display_metadata(params, "client_version")?;
    Ok(())
}

/// Correlation state for a single already-admitted transport connection.
/// Construction does not authenticate or authorize its peer.
pub(crate) struct SessionRequests {
    session: UuidId,
    seen: BTreeSet<UuidId>,
}

impl SessionRequests {
    pub(crate) fn new(session: UuidId, hello: UuidId) -> Self {
        Self {
            session,
            seen: BTreeSet::from([hello]),
        }
    }

    // The caller handles the version error after safe correlation, and must
    // close on any invalid request. Retain the hello request ID as well.
    pub(crate) fn correlate(&mut self, value: &Value) -> Result<UuidId> {
        if self.seen.len() > MAX_REQUESTS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let request = request_id(value)?;
        if uuid(value, "session_id")? != self.session || !self.seen.insert(request.clone()) {
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(request)
    }
}

pub(crate) enum Request {
    Status,
    Receipt(OperationId),
    Pause(PauseRequest),
}

pub(crate) fn parse_control(value: &Value) -> Result<Request> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn id(n: u32) -> UuidId {
        UuidId::parse(&format!("00000000-0000-4000-8000-{n:012}")).unwrap()
    }

    fn hello() -> Value {
        json!({"version":1,"type":"request","request_id":id(1),"method":"hello",
            "params":{"client_name":"fixture","client_version":"1"}})
    }

    fn status(number: u32, session: &UuidId) -> Value {
        json!({"version":1,"type":"request","request_id":id(number),"session_id":session,
            "method":"status.get","params":{}})
    }

    #[test]
    fn portable_wire_rejects_bad_lengths_and_strict_json() {
        let frame = encode_frame(&hello()).unwrap();
        let header: [u8; 4] = frame[..4].try_into().unwrap();
        assert_eq!(frame_length(header).unwrap(), frame.len() - 4);
        let decoded = decode_body(&frame[4..]).unwrap();
        validate_hello(&decoded).unwrap();
        for length in [0, MAX_FRAME_BYTES as u32 + 1, u32::MAX] {
            assert_eq!(
                frame_length(length.to_be_bytes()).unwrap_err().code(),
                ErrorCode::BudgetExceeded
            );
        }
        for body in [
            b"[]".as_slice(),
            b"{}".as_slice(),
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"{"a":{"b":0,"b":1}}"#.as_slice(),
            b"{\"a\":1e0}",
            b"{}{}",
            b"{\"a\":\"\xff\"}",
        ] {
            if body == b"{}" {
                assert!(validate_hello(&decode_body(body).unwrap()).is_err());
            } else {
                assert!(decode_body(body).is_err());
            }
        }
        assert!(encode_frame(&json!([])).is_err());
        assert_eq!(
            encode_frame(&json!({"value":"a".repeat(MAX_FRAME_BYTES)}))
                .unwrap_err()
                .code(),
            ErrorCode::BudgetExceeded
        );
        let mut forged = hello();
        forged["params"]["actor_id"] = json!("synthetic");
        assert!(validate_hello(&forged).is_err());
    }

    #[test]
    fn portable_wire_session_and_mutation_projection_are_bounded() {
        let session = id(80);
        let mut seen = SessionRequests::new(session.clone(), id(1));
        assert!(seen.correlate(&status(1, &session)).is_err());
        assert!(seen.correlate(&status(2, &id(81))).is_err());
        for n in 2..=65 {
            let request = status(n, &session);
            assert_eq!(seen.correlate(&request).unwrap(), id(n));
            assert!(matches!(parse_control(&request).unwrap(), Request::Status));
        }
        assert_eq!(
            seen.correlate(&status(66, &session)).unwrap_err().code(),
            ErrorCode::BudgetExceeded
        );
        let mut value = json!({"version":1,"type":"request","request_id":id(3),
            "session_id":session,"method":"service.pause","operation_id":id(4),
            "expected_state_revision":7,"params":{"scope":"all","reason":"fixture"}});
        match parse_control(&value).unwrap() {
            Request::Pause(pause) => {
                assert_eq!(pause.operation_id().as_str(), id(4).as_str());
                assert_eq!(pause.expected_revision().as_u64(), 7);
                assert_eq!(pause.reason(), "fixture");
            }
            _ => panic!("unexpected request"),
        }
        value["params"]["actor_id"] = json!("forged");
        assert!(parse_control(&value).is_err());
        value = json!({"version":1,"type":"request","request_id":id(3),"session_id":session,
            "method":"operation.get","params":{"operation_id":id(4)}});
        match parse_control(&value).unwrap() {
            Request::Receipt(operation) => assert_eq!(operation.as_str(), id(4).as_str()),
            _ => panic!("unexpected request"),
        }
        value["method"] = json!("approval.decide");
        assert!(parse_control(&value).is_err());
    }

    // Native Windows transport evidence only. No service, StateStore,
    // approval, actual credentials or customer data are available to this
    // listener. The default DACL is NOT admitted for production.
    #[cfg(windows)]
    mod windows_pipe {
        use super::*;
        use std::time::Duration;
        use tokio::{
            io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
            net::windows::named_pipe::{ClientOptions, PipeMode, ServerOptions},
            time::{Instant, timeout, timeout_at},
        };

        fn pipe_name() -> String {
            let mut bytes = [0_u8; 16];
            getrandom::fill(&mut bytes).unwrap();
            let suffix: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            format!(
                r"\\.\pipe\gpgsign-wire-test-{}-{suffix}",
                std::process::id()
            )
        }

        fn options() -> ServerOptions {
            let mut options = ServerOptions::new();
            options
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .max_instances(1)
                .pipe_mode(PipeMode::Byte)
                .in_buffer_size(4096)
                .out_buffer_size(4096);
            options
        }

        // This test adapter uses the same body/length codec as Linux, with a
        // single absolute deadline for header plus body. No canceled partial
        // frame can be reused: the caller drops the pipe on every failure.
        async fn read_frame(
            stream: &mut (impl AsyncRead + Unpin),
            deadline: Instant,
        ) -> Result<Value> {
            let mut header = [0; 4];
            timeout_at(deadline, stream.read_exact(&mut header))
                .await
                .map_err(|_| ErrorCode::Io)??;
            let mut body = vec![0; frame_length(header)?];
            timeout_at(deadline, stream.read_exact(&mut body))
                .await
                .map_err(|_| ErrorCode::Io)??;
            decode_body(&body)
        }

        async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), value: &Value) -> Result<()> {
            let bytes = encode_frame(value)?;
            timeout(Duration::from_secs(5), stream.write_all(&bytes))
                .await
                .map_err(|_| ErrorCode::Io)??;
            Ok(())
        }

        #[tokio::test]
        async fn windows_native_pipe_fragmented_frames_and_first_instance() {
            let name = pipe_name();
            let mut server = options().create(&name).unwrap();
            assert!(options().create(&name).is_err());
            let mut client = ClientOptions::new().open(&name).unwrap();
            timeout(Duration::from_secs(5), server.connect())
                .await
                .unwrap()
                .unwrap();
            let frame = encode_frame(&hello()).unwrap();
            let session = id(80);
            let sender = async {
                for part in frame.chunks(3) {
                    client.write_all(part).await.unwrap();
                }
                write_frame(&mut client, &status(2, &session))
                    .await
                    .unwrap();
                write_frame(&mut client, &status(3, &session))
                    .await
                    .unwrap();
            };
            let receiver = async {
                let deadline = Instant::now() + Duration::from_secs(5);
                let received = read_frame(&mut server, deadline).await.unwrap();
                validate_hello(&received).unwrap();
                let mut requests =
                    SessionRequests::new(session.clone(), request_id(&received).unwrap());
                for number in [2, 3] {
                    let request = read_frame(&mut server, deadline).await.unwrap();
                    assert_eq!(requests.correlate(&request).unwrap(), id(number));
                    assert!(matches!(parse_control(&request).unwrap(), Request::Status));
                }
            };
            timeout(Duration::from_secs(10), async {
                tokio::join!(sender, receiver);
            })
            .await
            .unwrap();
            // Synthetic echo, not an authenticated server response.
            write_frame(&mut server, &json!({"fixture":"complete"}))
                .await
                .unwrap();
            assert_eq!(
                read_frame(&mut client, Instant::now() + Duration::from_secs(5))
                    .await
                    .unwrap(),
                json!({"fixture":"complete"})
            );
        }

        #[tokio::test]
        async fn windows_native_pipe_bad_length_truncation_and_deadline() {
            for scenario in 0..3 {
                let name = pipe_name();
                let mut server = options().create(&name).unwrap();
                let mut client = ClientOptions::new().open(&name).unwrap();
                timeout(Duration::from_secs(5), server.connect())
                    .await
                    .unwrap()
                    .unwrap();
                match scenario {
                    0 => {
                        client
                            .write_all(&((MAX_FRAME_BYTES + 1) as u32).to_be_bytes())
                            .await
                            .unwrap();
                        assert_eq!(
                            read_frame(&mut server, Instant::now() + Duration::from_secs(5))
                                .await
                                .unwrap_err()
                                .code(),
                            ErrorCode::BudgetExceeded
                        );
                    }
                    1 => {
                        client.write_all(&8_u32.to_be_bytes()).await.unwrap();
                        client.write_all(b"{").await.unwrap();
                        drop(client);
                        assert!(
                            read_frame(&mut server, Instant::now() + Duration::from_secs(5))
                                .await
                                .is_err()
                        );
                    }
                    2 => {
                        client.write_all(&[0]).await.unwrap();
                        assert!(
                            read_frame(&mut server, Instant::now() + Duration::from_millis(100))
                                .await
                                .is_err()
                        );
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
}
