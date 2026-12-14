#![cfg(windows)]

//! Native evidence only. No production endpoint, authority or signer.

use std::{path::PathBuf, process::Stdio, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use gpgsign_state::windows_pipe_policy::WindowsPipePolicy;
use serde_json::Value;

fn number(value: &Value, field: &str) -> u32 {
    u32::try_from(value[field].as_u64().expect("numeric token field")).expect("bounded token field")
}

#[tokio::test]
async fn windows_native_peer_token_projection_and_reversion() {
    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/probe_windows_peer_token.ps1");
    let mut command = tokio::process::Command::new("pwsh");
    command
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File"])
        .arg(script)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(30), command.output())
        .await
        .expect("native peer probe deadline")
        .expect("native peer probe launch");
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let diagnostic = stderr
            .lines()
            .find(|line| {
                line.starts_with("PEER_PROBE_FAILURE:")
                    && line.len() <= 160
                    && line
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b":.-_".contains(&byte))
            })
            .unwrap_or("PEER_PROBE_FAILURE:unknown");
        panic!(
            "native peer probe failed ({:?}): {diagnostic}",
            output.status.code()
        );
    }
    assert!(
        output.stdout.len() <= 8192,
        "native peer probe output bound"
    );
    let value = gpgsign_contracts::parse_strict(&output.stdout).expect("native peer fixture JSON");
    let owner = value["owner"].as_str().expect("baseline owner");
    let logon = value["logon"].as_str().expect("baseline logon");
    let session = number(&value, "session");
    let policy = WindowsPipePolicy::new(owner, logon, session).expect("supported native policy");
    let wrong_session =
        WindowsPipePolicy::new(owner, logon, session ^ 1).expect("wrong session fixture");
    for (field, rejected) in [("normal", false), ("rejected", true)] {
        let peer = &value[field];
        assert_eq!(peer["level"].as_u64(), Some(2), "identification level");
        assert_eq!(peer["restored"].as_bool(), Some(true), "thread restoration");
        assert_eq!(peer["rejected"].as_bool(), Some(rejected));
        let encoded = peer["descriptor"].as_str().expect("actual pipe descriptor");
        let descriptor = STANDARD.decode(encoded).expect("descriptor base64");
        assert!(STANDARD.encode(&descriptor) == encoded);
        policy
            .check_descriptor(&descriptor)
            .expect("actual pipe policy");
        let peer_owner = peer["owner"].as_str().expect("peer owner");
        let peer_logon = peer["logon"].as_str().expect("peer logon");
        let attributes = number(peer, "attributes");
        let peer_session = number(peer, "session");
        policy
            .check_peer_projection(peer_owner, peer_logon, attributes, peer_session)
            .expect("actual connected peer projection");
        assert!(
            wrong_session
                .check_peer_projection(peer_owner, peer_logon, attributes, peer_session)
                .is_err(),
            "wrong session must fail"
        );
    }
}
