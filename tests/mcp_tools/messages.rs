//! Error messages over MCP: they point at the setting to change and never echo client-supplied
//! values (origins, grants).

use serde_json::json;
use webauthn_mcp::ErrorCode;
use webauthn_mcp::types::RequestOptionsJson;

use crate::common::{Alg, Overrides, SoftAuthenticator};
use crate::harness::{
    GEN_AUTH, VERIFY_AUTH, call_tool, caller_credential, error_message, expect_code, handle,
    new_server, register, signed_in, structured,
};

#[test]
fn default_rejection_message_points_at_the_allow_caller_credentials_setting() {
    let mut server = new_server();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let (ceremony, response) = signed_in(&mut server, &mut auth, None, None);

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response, "credential": caller_credential(&auth) }),
    );

    expect_code(&reply, ErrorCode::CredentialNotFound);
    assert!(
        error_message(&reply).contains("allowCallerCredentials"),
        "{reply}"
    );
}

#[test]
fn rejected_origin_is_not_echoed_in_the_error_message() {
    let mut server = new_server();
    let owner = handle(1);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    register(&mut server, &mut auth, &owner);
    let evil = "https://evil-origin-marker.example";
    let started = structured(&call_tool(&mut server, GEN_AUTH, json!({})));
    let options: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let overrides = Overrides {
        origin: Some(evil.to_owned()),
        ..Overrides::default()
    };
    let response = serde_json::to_value(auth.authenticate(&options, &overrides)).unwrap();

    let reply = call_tool(
        &mut server,
        VERIFY_AUTH,
        json!({ "ceremonyId": started["ceremonyId"], "response": response }),
    );

    expect_code(&reply, ErrorCode::OriginMismatch);
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !text.contains("evil-origin-marker"),
        "the error echoes the rejected origin: {text}"
    );
    assert!(!reply.to_string().contains("evil-origin-marker"), "{reply}");
}
