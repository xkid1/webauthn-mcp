//! MCP protocol tests: dual-era lifecycle, tool calls end-to-end, resources, transport limits.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value
)]

mod common;

use std::io::Cursor;

use common::{Alg, Overrides, SoftAuthenticator, config};
use serde_json::{Value, json};
use webauthn_mcp::apps::mcp::{McpServer, serve, transport::MAX_MESSAGE_BYTES};
use webauthn_mcp::apps::server_side::RelyingParty;
use webauthn_mcp::types::{CreationOptionsJson, RequestOptionsJson};

const MODERN: &str = "2026-07-28";

fn server() -> McpServer {
    McpServer::new(RelyingParty::new(config()).unwrap())
}

fn meta() -> Value {
    json!({ "io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {} })
}

fn rpc(server: &mut McpServer, id: u64, method: &str, mut params: Value) -> Value {
    if params.get("_meta").is_none() {
        params["_meta"] = meta();
    }
    let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
    serde_json::from_str(&server.handle_message(&msg.to_string()).unwrap()).unwrap()
}

fn call(server: &mut McpServer, name: &str, arguments: Value) -> Value {
    let r = rpc(
        server,
        99,
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    );
    assert_eq!(r["result"]["resultType"], "complete", "{r}");
    r["result"].clone()
}

fn ok(result: &Value) -> Value {
    assert_eq!(result["isError"], false, "{result}");
    result["structuredContent"].clone()
}

fn err_code(result: &Value) -> String {
    assert_eq!(result["isError"], true, "{result}");
    result["structuredContent"]["error"]["code"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn discover_and_modern_results() {
    let mut s = server();
    let d = rpc(&mut s, 1, "server/discover", json!({}));
    let r = &d["result"];
    assert_eq!(r["resultType"], "complete");
    assert_eq!(r["supportedVersions"][0], MODERN);
    assert!(r["capabilities"]["tools"].is_object());
    assert_eq!(
        r["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "webauthn-mcp"
    );
    assert!(r["ttlMs"].as_u64().is_some() && r["cacheScope"] == "public");

    // Probe without _meta must also work (stdio backward-compat probe).
    let probe = s
        .handle_message(r#"{"jsonrpc":"2.0","id":2,"method":"server/discover"}"#)
        .unwrap();
    assert!(probe.contains("supportedVersions"));

    let tools = rpc(&mut s, 3, "tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names.first(),
        Some(&"webauthn_generate_registration_options")
    );
    assert_eq!(names.len(), 10);
    for t in tools["result"]["tools"].as_array().unwrap() {
        assert_eq!(t["inputSchema"]["type"], "object");
        assert!(t["annotations"]["readOnlyHint"].is_boolean());
    }
    assert!(tools["result"]["ttlMs"].is_u64());
}

#[test]
fn version_errors_and_legacy_handshake() {
    let mut s = server();
    let bad = rpc(
        &mut s,
        1,
        "tools/list",
        json!({ "_meta": { "io.modelcontextprotocol/protocolVersion": "1900-01-01" } }),
    );
    assert_eq!(bad["error"]["code"], -32022);
    assert_eq!(bad["error"]["data"]["requested"], "1900-01-01");
    assert!(
        bad["error"]["data"]["supported"]
            .as_array()
            .unwrap()
            .contains(&json!(MODERN))
    );

    let missing = s
        .handle_message(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .unwrap();
    assert!(missing.contains("-32602"));

    // Modern era: ping was removed.
    assert_eq!(rpc(&mut s, 3, "ping", json!({}))["error"]["code"], -32601);

    let init = s
        .handle_message(r#"{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#)
        .unwrap();
    let init: Value = serde_json::from_str(&init).unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert!(init["result"].get("resultType").is_none());
    assert!(
        s.handle_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none()
    );
    let ping = s
        .handle_message(r#"{"jsonrpc":"2.0","id":5,"method":"ping"}"#)
        .unwrap();
    assert!(ping.contains(r#""result":{}"#));
    let legacy_list = s
        .handle_message(r#"{"jsonrpc":"2.0","id":6,"method":"tools/list"}"#)
        .unwrap();
    assert!(
        legacy_list.contains("webauthn_verify_registration") && !legacy_list.contains("resultType")
    );

    let unknown = s
        .handle_message(r#"{"jsonrpc":"2.0","id":7,"method":"initialize","params":{"protocolVersion":"2099-01-01"}}"#)
        .unwrap();
    assert!(
        unknown.contains("2025-11-25"),
        "falls back to latest legacy version"
    );
}

#[test]
fn malformed_messages() {
    let mut s = server();
    assert!(s.handle_message("{not json").unwrap().contains("-32700"));
    assert!(s.handle_message("[]").unwrap().contains("batching"));
    assert!(
        s.handle_message(r#"{"jsonrpc":"1.0","id":1,"method":"server/discover"}"#)
            .unwrap()
            .contains("-32600")
    );
    assert!(
        s.handle_message(r#"{"jsonrpc":"2.0","id":null,"method":"server/discover"}"#)
            .unwrap()
            .contains("-32600")
    );
    let unknown_tool = rpc(
        &mut s,
        2,
        "tools/call",
        json!({ "name": "rm_rf", "arguments": {} }),
    );
    assert_eq!(unknown_tool["error"]["code"], -32602);
    let missing_res = rpc(
        &mut s,
        3,
        "resources/read",
        json!({ "uri": "webauthn://nope" }),
    );
    assert_eq!(missing_res["error"]["code"], -32602);
}

#[test]
fn full_passkey_lifecycle_over_tools() {
    let mut s = server();
    let mut auth = SoftAuthenticator::new(Alg::Es256);

    // Register
    let started = ok(&call(
        &mut s,
        "webauthn_generate_registration_options",
        json!({ "user": { "name": "bob@example.com" } }),
    ));
    let ceremony = started["ceremonyId"].as_str().unwrap().to_owned();
    let options: CreationOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let response = serde_json::to_value(auth.register(&options, &Overrides::default())).unwrap();
    let reg = ok(&call(
        &mut s,
        "webauthn_verify_registration",
        json!({ "ceremonyId": ceremony, "response": response }),
    ));
    assert_eq!(reg["stored"], true);
    assert_eq!(reg["credential"]["id"], auth.id());
    let user_id = reg["userId"].as_str().unwrap().to_owned();

    // Replay → tool error with stable code (not a protocol error).
    let replay = call(
        &mut s,
        "webauthn_verify_registration",
        json!({ "ceremonyId": ceremony, "response": response }),
    );
    assert_eq!(err_code(&replay), "CHALLENGE_NOT_FOUND");

    // List
    let listed = ok(&call(
        &mut s,
        "webauthn_list_credentials",
        json!({ "userId": user_id }),
    ));
    assert_eq!(listed["count"], 1);

    // Sign in (restricted to the user)
    let started = ok(&call(
        &mut s,
        "webauthn_generate_authentication_options",
        json!({ "userId": user_id }),
    ));
    let options: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    assert_eq!(options.allow_credentials.len(), 1);
    let assertion =
        serde_json::to_value(auth.authenticate(&options, &Overrides::default())).unwrap();
    let signed_in = ok(&call(
        &mut s,
        "webauthn_verify_authentication",
        json!({ "ceremonyId": started["ceremonyId"], "response": assertion }),
    ));
    assert_eq!(signed_in["newCounter"], 1);
    assert_eq!(signed_in["userName"], "bob@example.com");

    // Tampered assertion → SIGNATURE_INVALID
    let started = ok(&call(
        &mut s,
        "webauthn_generate_authentication_options",
        json!({}),
    ));
    let options: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let bad = serde_json::to_value(auth.authenticate(
        &options,
        &Overrides {
            corrupt_signature: true,
            ..Overrides::default()
        },
    ))
    .unwrap();
    let r = call(
        &mut s,
        "webauthn_verify_authentication",
        json!({ "ceremonyId": started["ceremonyId"], "response": bad }),
    );
    assert_eq!(err_code(&r), "SIGNATURE_INVALID");

    // Inspect never verifies
    let inspected = ok(&call(
        &mut s,
        "webauthn_inspect",
        json!({ "registrationResponse": response }),
    ));
    assert_eq!(inspected["verified"], false);
    assert_eq!(inspected["attestationObject"]["fmt"], "none");
    assert_eq!(
        inspected["attestationObject"]["authData"]["attestedCredentialData"]["algorithm"],
        "ES256"
    );

    // Delete
    let deleted = ok(&call(
        &mut s,
        "webauthn_delete_credential",
        json!({ "credentialId": auth.id() }),
    ));
    assert_eq!(deleted["deleted"], true);
    assert_eq!(
        ok(&call(&mut s, "webauthn_list_credentials", json!({})))["count"],
        0
    );
}

#[test]
fn argument_validation_is_strict() {
    let mut s = server();
    let unknown_field = call(
        &mut s,
        "webauthn_generate_registration_options",
        json!({ "user": { "name": "x" }, "rpId": "evil.com" }),
    );
    assert_eq!(err_code(&unknown_field), "INVALID_INPUT");
    let bad_enum = call(
        &mut s,
        "webauthn_generate_authentication_options",
        json!({ "userVerification": "always" }),
    );
    assert_eq!(err_code(&bad_enum), "INVALID_INPUT");
    let both = call(
        &mut s,
        "webauthn_verify_registration",
        json!({ "ceremonyId": "a", "expectedChallenge": "AAAA", "response": {} }),
    );
    assert_eq!(err_code(&both), "INVALID_INPUT");
}

#[test]
fn android_helpers_config_and_resources() {
    let mut s = server();
    let fp = "FA:C6:17:45:DC:09:03:78:6F:B9:ED:E6:2A:96:2B:39:9F:73:48:F0:BB:6F:89:9B:83:32:66:75:91:03:3B:9C";
    let o = ok(&call(
        &mut s,
        "webauthn_android_origin",
        json!({ "fingerprint": fp }),
    ));
    assert!(
        o["origin"]
            .as_str()
            .unwrap()
            .starts_with("android:apk-key-hash:")
    );
    assert_eq!(o["fingerprint"], fp);
    let links = ok(&call(
        &mut s,
        "webauthn_build_asset_links",
        json!({ "apps": [{ "packageName": "com.example.app", "sha256CertFingerprints": [fp] }] }),
    ));
    assert_eq!(
        links["url"],
        "https://example.com/.well-known/assetlinks.json"
    );
    assert_eq!(
        links["assetlinks"][0]["target"]["package_name"],
        "com.example.app"
    );

    let cfg = ok(&call(&mut s, "webauthn_get_config", json!({})));
    assert_eq!(cfg["rpId"], "example.com");
    assert_eq!(
        cfg["supportedAlgorithms"],
        json!(["EdDSA", "ES256", "RS256"])
    );

    let list = rpc(&mut s, 1, "resources/list", json!({}));
    assert_eq!(list["result"]["resources"].as_array().unwrap().len(), 3);
    let codes = rpc(
        &mut s,
        2,
        "resources/read",
        json!({ "uri": "webauthn://error-codes" }),
    );
    assert!(
        codes["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("COUNTER_REGRESSION")
    );
}

#[test]
fn transport_framing_and_size_limit() {
    let mut s = server();
    let discover = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#;
    let huge = format!("{}\n", "x".repeat(MAX_MESSAGE_BYTES + 10));
    let input = format!(
        "{discover}\n\n{huge}{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}\n{discover}"
    );
    let mut out = Vec::new();
    serve(&mut s, &mut Cursor::new(input.into_bytes()), &mut out).unwrap();
    let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "discover, too-large error, discover (blank line and notification produce nothing)"
    );
    assert!(lines[1].contains("Message too large"));
    assert!(
        lines[2].contains("supportedVersions"),
        "final line without trailing newline still handled"
    );
}

#[test]
fn error_codes_resource_documents_every_enrollment_and_store_code() {
    let mut s = server();

    let codes = rpc(
        &mut s,
        2,
        "resources/read",
        json!({ "uri": "webauthn://error-codes" }),
    );

    let text = codes["result"]["contents"][0]["text"].as_str().unwrap();
    for code in ["STORE_LIMIT_REACHED", "ENROLLMENT_NOT_AUTHORIZED"] {
        assert!(text.contains(code), "{code} is missing from the resource");
    }
}
