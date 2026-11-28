//! A saturated tombstone list must fail closed: deleting is refused with `STORE_LIMIT_REACHED`,
//! and the tombstoned victim stays protected from enrollment and from caller-credential claims.
//! The file-backed server and the library share one credentials file.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use webauthn_mcp::ErrorCode;
use webauthn_mcp::apps::mcp::McpServer;
use webauthn_mcp::apps::server_side::{MAX_TOMBSTONED_USERS, RelyingParty, resolve};
use webauthn_mcp::utils::{base64url, random_bytes};

use crate::common::{Alg, SoftAuthenticator, base_config};
use crate::harness::{
    DELETE, VERIFY_AUTH, call_tool, caller_credential, expect_code, expect_success, handle,
    register, signed_in, try_register,
};

/// A unique temporary directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "webauthn-mcp-saturation-{}",
            base64url::encode(&random_bytes(8).unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join("credentials.json")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn server_on(path: &Path) -> McpServer {
    let mut cfg = base_config();
    cfg.credentials_file = Some(path.display().to_string());
    cfg.allow_caller_credentials = Some(true);
    McpServer::new(RelyingParty::new(resolve(cfg).unwrap()).unwrap())
}

fn delete(server: &mut McpServer, auth: &SoftAuthenticator) -> Value {
    call_tool(server, DELETE, json!({ "credentialId": auth.id() }))
}

/// Append fillers to the tombstone list until it is at the cap (victim stays the oldest).
fn saturate(path: &Path) -> Vec<String> {
    let mut file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut list = file["tombstonedUserIds"].as_array().unwrap().clone();
    let fillers: Vec<String> = (0..MAX_TOMBSTONED_USERS - list.len())
        .map(|i| base64url::encode(&u32::try_from(i).unwrap().to_be_bytes()))
        .collect();
    list.extend(fillers.iter().map(|f| json!(f)));
    file["tombstonedUserIds"] = json!(list);
    std::fs::write(path, file.to_string()).unwrap();
    fillers
}

#[test]
fn saturated_tombstone_list_refuses_deletes_and_keeps_the_victim_protected_over_mcp() {
    let dir = TempDir::new();
    let (victim, other) = (handle(1), handle(2));
    let mut server = server_on(&dir.file());
    let mut victim_auth = SoftAuthenticator::new(Alg::Es256);
    let mut other_auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut victim_auth, &victim);
    expect_success(&delete(&mut server, &victim_auth));
    register(&mut server, &mut other_auth, &other);
    drop(server);
    let fillers = saturate(&dir.file());
    let mut server = server_on(&dir.file());

    let refused = delete(&mut server, &other_auth);

    expect_code(&refused, ErrorCode::StoreLimitReached);
    let enroll = try_register(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &victim,
    );
    expect_code(&enroll, ErrorCode::EnrollmentNotAuthorized);
    let mut attacker = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut attacker, None, None);
    let claim = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({
            "ceremonyId": ceremony,
            "response": response,
            "credential": caller_credential(&attacker),
            "expectedUserHandle": victim
        }),
    );
    expect_code(&claim, ErrorCode::UserHandleMismatch);

    // An operator prunes an unrelated tombstone (library only); the delete then succeeds.
    drop(server);
    let mut operator = RelyingParty::new({
        let mut cfg = resolve(base_config()).unwrap();
        cfg.credentials_file = Some(dir.file());
        cfg
    })
    .unwrap();
    assert!(
        operator
            .credentials_mut()
            .clear_tombstone(&fillers[0])
            .unwrap()
    );
    drop(operator);
    let mut server = server_on(&dir.file());
    let deleted = expect_success(&delete(&mut server, &other_auth));
    assert_eq!(deleted["deleted"], true);
    let still_refused = try_register(
        &mut server,
        &mut SoftAuthenticator::new(Alg::Es256),
        &victim,
    );
    expect_code(&still_refused, ErrorCode::EnrollmentNotAuthorized);
}

#[test]
fn refused_delete_over_mcp_leaves_the_credential_usable() {
    let dir = TempDir::new();
    let (victim, other) = (handle(1), handle(2));
    let mut server = server_on(&dir.file());
    let mut victim_auth = SoftAuthenticator::new(Alg::Es256);
    let mut other_auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut victim_auth, &victim);
    expect_success(&delete(&mut server, &victim_auth));
    register(&mut server, &mut other_auth, &other);
    drop(server);
    saturate(&dir.file());
    let mut server = server_on(&dir.file());
    expect_code(
        &delete(&mut server, &other_auth),
        ErrorCode::StoreLimitReached,
    );

    let (ceremony, response) = signed_in(&mut server, &mut other_auth, None, Some(&other));
    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response }),
    );

    assert_eq!(expect_success(&reply)["userId"], other);
}
