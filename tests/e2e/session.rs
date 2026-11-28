//! JSON-RPC and MCP session behaviour as a client library would exercise it: malformed input,
//! notifications, batches, id handling, the two protocol eras and process lifecycle.

use std::time::Duration;

use serde_json::{Value, json};
use webauthn_mcp::apps::mcp::transport::MAX_MESSAGE_BYTES;

use crate::common::process::{Client, EXPECTED_TOOLS};

fn assert_alive(client: &mut Client) {
    let reply = client.tool("webauthn_get_config", &json!({}));
    assert_eq!(reply.ok()["rpId"], "example.com");
}

// ---------------------------------------------------------------------------
// Malformed and unusual messages
// ---------------------------------------------------------------------------

#[test]
fn malformed_json_is_a_parse_error_with_a_null_id_and_the_session_continues() {
    let mut client = Client::start();

    for garbage in [
        "{not json",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":",
        "\u{1}\u{2}",
        "nul",
    ] {
        client.send_raw(garbage);
        let reply = client.read_response();

        assert_eq!(reply["error"]["code"], -32700, "{garbage:?}: {reply}");
        assert_eq!(reply["id"], Value::Null);
        assert_alive(&mut client);
    }
    client.finish(Duration::from_secs(2));
}

#[test]
fn invalid_utf8_line_is_a_parse_error_and_the_session_continues() {
    let mut client = Client::start();

    client.send_bytes(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xff\xfe\"}\n");
    let reply = client.read_response();

    assert_eq!(reply["error"]["code"], -32700);
    assert_alive(&mut client);
    client.finish(Duration::from_secs(2));
}

#[test]
fn unknown_method_is_method_not_found_naming_the_method_and_keeps_the_id() {
    let mut client = Client::start();

    let reply = client.modern("does/not/exist", &json!({}));

    assert_eq!(reply["error"]["code"], -32601);
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("does/not/exist")
    );
    assert_alive(&mut client);
    client.finish(Duration::from_secs(2));
}

#[test]
fn notifications_get_no_response_at_all() {
    let mut client = Client::start();

    client.notify("notifications/initialized", &json!({}));
    client.notify("notifications/cancelled", &json!({ "requestId": 1 }));
    client.notify("some/unknown/notification", &json!({}));
    client.notify("tools/list", &json!({}));
    // Ordering proves it: if any notification had been answered, its reply would arrive
    // before the reply to this request, and the id check would fail.
    let reply = client.modern("tools/list", &json!({}));

    assert_eq!(
        reply["result"]["tools"].as_array().unwrap().len(),
        EXPECTED_TOOLS.len()
    );
    assert!(
        client.notifications.is_empty(),
        "unexpected server output: {:?}",
        client.notifications
    );
    client.finish(Duration::from_secs(2));
}

#[test]
fn blank_lines_are_ignored() {
    let mut client = Client::start();

    client.send_raw("");
    client.send_raw("   ");
    let reply = client.modern("tools/list", &json!({}));

    assert!(reply["result"]["tools"].is_array());
    client.finish(Duration::from_secs(2));
}

#[test]
fn json_rpc_batches_are_rejected_with_an_explanation_and_the_session_continues() {
    let mut client = Client::start();

    client.send_raw(
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#,
    );
    let reply = client.read_response();

    assert_eq!(reply["error"]["code"], -32600);
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("batch"),
        "{reply}"
    );
    assert_eq!(reply["id"], Value::Null);
    assert_alive(&mut client);
    client.finish(Duration::from_secs(2));
}

#[test]
fn structurally_invalid_requests_are_invalid_request_errors() {
    let mut client = Client::start();
    let cases = [
        ("5", Value::Null),
        ("\"text\"", Value::Null),
        ("null", Value::Null),
        (r#"{"id":1,"method":"tools/list"}"#, json!(1)),
        (
            r#"{"jsonrpc":"1.0","id":2,"method":"tools/list"}"#,
            json!(2),
        ),
        (
            r#"{"jsonrpc":"2.0","id":{"a":1},"method":"tools/list"}"#,
            Value::Null,
        ),
        (r#"{"jsonrpc":"2.0","id":3}"#, json!(3)),
    ];

    for (line, id) in cases {
        client.send_raw(line);
        let reply = client.read_response();

        assert_eq!(reply["error"]["code"], -32600, "{line}: {reply}");
        assert_eq!(reply["id"], id, "{line}");
    }
    assert_alive(&mut client);
    client.finish(Duration::from_secs(2));
}

#[test]
fn oversized_line_is_rejected_with_an_error_and_the_session_continues() {
    let mut client = Client::start();

    client.send_raw(&"x".repeat(MAX_MESSAGE_BYTES + 10));
    let reply = client.read_response();

    assert_eq!(reply["error"]["code"], -32600);
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("too large"),
        "{reply}"
    );
    assert_alive(&mut client);
    client.finish(Duration::from_secs(2));
}

#[test]
fn oversized_tool_call_is_rejected_before_it_reaches_the_tools() {
    let mut client = Client::start();
    let huge = json!({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": { "name": "webauthn_inspect", "arguments": { "clientDataJSON": "A".repeat(MAX_MESSAGE_BYTES) } }
    });

    client.send(&huge);
    let reply = client.read_response();

    assert_eq!(reply["error"]["code"], -32600);
    assert_alive(&mut client);
    client.finish(Duration::from_secs(2));
}

// ---------------------------------------------------------------------------
// Protocol eras
// ---------------------------------------------------------------------------

#[test]
fn request_without_a_protocol_version_before_initialize_is_invalid_params_listing_the_versions() {
    let mut client = Client::start();

    let reply = client.request("tools/list", &json!({}));

    assert_eq!(reply["error"]["code"], -32602);
    let supported = reply["error"]["data"]["supported"].as_array().unwrap();
    assert!(supported.contains(&json!("2026-07-28")), "{reply}");
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("initialize")
    );
    client.finish(Duration::from_secs(2));
}

#[test]
fn unsupported_protocol_version_is_reported_with_the_supported_list() {
    let mut client = Client::start();

    let reply = client.request(
        "tools/list",
        &json!({ "_meta": { "io.modelcontextprotocol/protocolVersion": "1999-01-01" } }),
    );

    assert_eq!(reply["error"]["code"], -32022);
    assert_eq!(reply["error"]["data"]["requested"], "1999-01-01");
    assert!(
        reply["error"]["data"]["supported"]
            .as_array()
            .unwrap()
            .len()
            >= 2
    );
    client.finish(Duration::from_secs(2));
}

#[test]
fn initialize_negotiates_each_legacy_version_and_falls_back_for_unknown_ones() {
    for (requested, expected) in [
        ("2025-11-25", "2025-11-25"),
        ("2025-06-18", "2025-06-18"),
        ("2025-03-26", "2025-03-26"),
        ("2024-11-05", "2025-11-25"),
        ("2026-07-28", "2025-11-25"),
        ("nonsense", "2025-11-25"),
    ] {
        let mut client = Client::start();

        let init = client.initialize_legacy(requested);

        assert_eq!(init["protocolVersion"], expected, "requested {requested}");
        client.finish(Duration::from_secs(2));
    }
}

#[test]
fn duplicate_initialize_is_accepted_and_the_session_keeps_working() {
    let mut client = Client::start();

    let first = client.initialize_legacy("2025-06-18");
    let second = client.initialize_legacy("2025-11-25");

    assert_eq!(first["protocolVersion"], "2025-06-18");
    assert_eq!(second["protocolVersion"], "2025-11-25");
    let tools = client.request("tools/list", &json!({}));
    assert_eq!(
        tools["result"]["tools"].as_array().unwrap().len(),
        EXPECTED_TOOLS.len()
    );
    client.finish(Duration::from_secs(2));
}

#[test]
fn legacy_session_works_without_per_request_meta_and_has_no_modern_result_fields() {
    let mut client = Client::start();
    client.initialize_legacy("2025-11-25");

    let tools = client.request("tools/list", &json!({}));
    let call = client.request(
        "tools/call",
        &json!({ "name": "webauthn_get_config", "arguments": {} }),
    );

    assert!(tools["result"].get("resultType").is_none(), "{tools}");
    assert_eq!(call["result"]["isError"], false);
    client.finish(Duration::from_secs(2));
}

#[test]
fn modern_and_legacy_requests_can_share_one_session() {
    let mut client = Client::start();
    client.initialize_legacy("2025-11-25");

    let modern = client.modern("tools/list", &json!({}));
    let legacy = client.request("tools/list", &json!({}));

    assert_eq!(modern["result"]["resultType"], "complete");
    assert!(legacy["result"].get("resultType").is_none());
    client.finish(Duration::from_secs(2));
}

#[test]
fn ping_works_in_a_legacy_session() {
    let mut client = Client::start();
    client.initialize_legacy("2025-11-25");

    let reply = client.request("ping", &json!({}));

    assert_eq!(reply["result"], json!({}));
    client.finish(Duration::from_secs(2));
}

#[test]
fn modern_era_has_no_ping_and_answers_method_not_found() {
    // `ping` was removed from the 2026-07-28 protocol era (and exists only in the legacy one).
    let mut client = Client::start();

    let reply = client.modern("ping", &json!({}));

    assert_eq!(reply["error"]["code"], -32601, "{reply}");
    client.finish(Duration::from_secs(2));
}

#[test]
fn templates_list_is_empty_and_server_discover_reports_instructions() {
    let mut client = Client::start();

    let templates = client.modern("resources/templates/list", &json!({}));
    let discover = client.request("server/discover", &json!({}));

    assert_eq!(templates["result"]["resourceTemplates"], json!([]));
    assert!(discover["result"]["instructions"].as_str().unwrap().len() > 100);
    client.finish(Duration::from_secs(2));
}

// ---------------------------------------------------------------------------
// ids and volume
// ---------------------------------------------------------------------------

#[test]
fn one_hundred_requests_with_mixed_ids_are_all_answered_with_matching_ids() {
    let mut client = Client::start();

    for n in 0..100u32 {
        let id = match n % 4 {
            0 => json!(n),
            1 => json!(format!("req-{n}")),
            2 => json!(i64::MAX - i64::from(n)),
            _ => json!(format!("ünïcode-{n}-✓")),
        };
        let reply = if n % 2 == 0 {
            client.request_with_id(&id, "tools/list", &json!({ "_meta": meta() }))
        } else {
            client.request_with_id(
                &id,
                "tools/call",
                &json!({ "name": "webauthn_get_config", "arguments": {}, "_meta": meta() }),
            )
        };

        assert_eq!(reply["id"], id);
        assert!(reply.get("result").is_some(), "{reply}");
    }
    client.finish(Duration::from_secs(2));
}

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    })
}

#[test]
fn zero_and_negative_and_empty_string_ids_are_echoed() {
    let mut client = Client::start();

    for id in [json!(0), json!(-5), json!(""), json!(1.5)] {
        let reply = client.request_with_id(&id, "tools/list", &json!({ "_meta": meta() }));

        assert_eq!(reply["id"], id);
        assert!(reply.get("result").is_some(), "{reply}");
    }
    client.finish(Duration::from_secs(2));
}

// ---------------------------------------------------------------------------
// Process lifecycle
// ---------------------------------------------------------------------------

#[test]
fn stdin_eof_ends_the_process_with_status_zero_and_no_panic() {
    let mut client = Client::start();
    assert_alive(&mut client);

    let finished = client.finish(Duration::from_secs(2));

    assert!(finished.status.success());
    assert!(!finished.stderr.contains("panicked"), "{}", finished.stderr);
}

#[test]
fn final_line_without_a_newline_is_still_answered_before_exit() {
    let mut client = Client::start();

    client.send_raw_without_newline(&format!(
        r#"{{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{{"_meta":{}}}}}"#,
        meta()
    ));
    client.close_stdin();
    let reply = client.read_response();

    assert_eq!(reply["id"], 9);
    assert!(client.wait_exit(Duration::from_secs(2)).success());
}

#[test]
fn client_that_closes_stdin_mid_request_gets_the_answer_and_a_clean_exit() {
    let mut client = Client::start();
    client.send(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "webauthn_get_config", "arguments": {}, "_meta": meta() }
    }));
    client.close_stdin();

    let status = client.wait_exit(Duration::from_secs(5));

    assert!(status.success(), "{status:?}");
}

#[test]
fn killing_the_server_is_reaped_without_hanging() {
    let mut client = Client::start();
    assert_alive(&mut client);

    client.kill();

    // Dropping the client after a kill must not block or leave a process behind.
    drop(client);
}
