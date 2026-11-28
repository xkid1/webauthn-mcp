//! User verification over MCP: grants need a user-verified, counter-clean sign-in, and
//! `requireUserVerification` is a floor (config OR call) that a call can raise but never lower.

use serde_json::{Value, json};
use webauthn_mcp::ErrorCode;
use webauthn_mcp::apps::mcp::McpServer;
use webauthn_mcp::types::{CounterPolicy, CreationOptionsJson, RequestOptionsJson};

use crate::common::{Alg, Overrides, SoftAuthenticator, flags};
use crate::harness::{
    GEN_AUTH, GEN_REG, VERIFY_AUTH, VERIFY_REG, call_tool, expect_code, expect_success, handle,
    new_server, register, server_with, structured,
};

fn up_only() -> Overrides {
    Overrides {
        flags: Some(flags::UP),
        ..Overrides::default()
    }
}

/// Sign in with a stored `auth`, answering with `overrides`; `call_uv` is the per-call flag.
fn sign_in(
    server: &mut McpServer,
    auth: &mut SoftAuthenticator,
    overrides: &Overrides,
    call_uv: Option<bool>,
) -> Value {
    let started = structured(&call_tool(server, GEN_AUTH, json!({})));
    let options: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let response = serde_json::to_value(auth.authenticate(&options, overrides)).unwrap();
    let mut args = json!({ "ceremonyId": started["ceremonyId"], "response": response });
    if let Some(uv) = call_uv {
        args["requireUserVerification"] = json!(uv);
    }
    call_tool(server, VERIFY_AUTH, args)
}

/// Verify (and store) a registration made with `overrides` for a new user.
fn register_with(server: &mut McpServer, overrides: &Overrides, call_uv: Option<bool>) -> Value {
    let started = structured(&call_tool(
        server,
        GEN_REG,
        json!({ "user": { "name": "uv@example.com" } }),
    ));
    let options: CreationOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let response = SoftAuthenticator::new(Alg::Es256).register(&options, overrides);
    let mut args = json!({
        "ceremonyId": started["ceremonyId"],
        "response": serde_json::to_value(response).unwrap()
    });
    if let Some(uv) = call_uv {
        args["requireUserVerification"] = json!(uv);
    }
    call_tool(server, VERIFY_REG, args)
}

fn up_only_registration() -> Overrides {
    Overrides {
        flags: Some(flags::UP | flags::AT),
        ..Overrides::default()
    }
}

fn uv_config_server() -> McpServer {
    server_with(|cfg| cfg.require_user_verification = Some(true))
}

// ---------------------------------------------------------------------------
// Grants need UV and a clean counter
// ---------------------------------------------------------------------------

#[test]
fn user_present_only_sign_in_succeeds_without_an_enrollment_grant() {
    let mut server = new_server();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &handle(1));

    let result = expect_success(&sign_in(&mut server, &mut auth, &up_only(), None));

    assert_eq!(result["userId"], handle(1));
    assert!(result.get("enrollmentGrant").is_none(), "{result}");
    assert!(
        result.get("enrollmentGrantExpiresAtMs").is_none(),
        "{result}"
    );
}

#[test]
fn user_verified_sign_in_returns_an_enrollment_grant() {
    let mut server = new_server();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &handle(1));

    let result = expect_success(&sign_in(
        &mut server,
        &mut auth,
        &Overrides::default(),
        None,
    ));

    assert!(result["enrollmentGrant"].is_string(), "{result}");
}

#[test]
fn lenient_counter_regression_succeeds_with_a_warning_and_no_grant() {
    let mut server = server_with(|cfg| cfg.counter_policy = Some(CounterPolicy::Lenient));
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &handle(1));
    let clean = expect_success(&sign_in(
        &mut server,
        &mut auth,
        &Overrides::default(),
        None,
    ));
    assert!(clean["enrollmentGrant"].is_string(), "control: {clean}");
    let regressed = Overrides {
        sign_count: Some(auth.sign_count),
        ..Overrides::default()
    };

    let result = expect_success(&sign_in(&mut server, &mut auth, &regressed, None));

    assert_eq!(result["counterWarning"], true, "{result}");
    assert!(result.get("enrollmentGrant").is_none(), "{result}");
}

// ---------------------------------------------------------------------------
// requireUserVerification is a floor
// ---------------------------------------------------------------------------

#[test]
fn config_uv_floor_is_not_lowered_by_call_false_for_authentication() {
    let mut server = uv_config_server();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &handle(1));

    for call in [None, Some(false)] {
        let reply = sign_in(&mut server, &mut auth, &up_only(), call);

        expect_code(&reply, ErrorCode::UserVerificationRequired);
    }
}

#[test]
fn config_uv_floor_is_not_lowered_by_call_false_for_registration() {
    let mut server = uv_config_server();

    for call in [None, Some(false)] {
        let reply = register_with(&mut server, &up_only_registration(), call);

        expect_code(&reply, ErrorCode::UserVerificationRequired);
    }
}

#[test]
fn config_uv_floor_accepts_user_verified_input_with_call_false() {
    let mut server = uv_config_server();

    let reply = register_with(&mut server, &Overrides::default(), Some(false));

    assert_eq!(expect_success(&reply)["stored"], true);
}

#[test]
fn call_true_tightens_a_lenient_config_for_authentication_and_registration() {
    let mut server = new_server();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &handle(1));
    expect_success(&sign_in(&mut server, &mut auth, &up_only(), Some(false)));

    let sign_in_reply = sign_in(&mut server, &mut auth, &up_only(), Some(true));
    let registration = register_with(&mut server, &up_only_registration(), Some(true));

    expect_code(&sign_in_reply, ErrorCode::UserVerificationRequired);
    expect_code(&registration, ErrorCode::UserVerificationRequired);
}

#[test]
fn lenient_config_accepts_user_present_only_registration_by_default() {
    let mut server = new_server();

    let reply = register_with(&mut server, &up_only_registration(), None);

    assert_eq!(expect_success(&reply)["stored"], true);
}
