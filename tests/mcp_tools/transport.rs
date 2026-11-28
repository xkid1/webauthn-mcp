//! Transport size limits and framing, driven through `serve` with a 4 KiB reader buffer so a
//! 1 MiB message is read across ~256 `fill_buf` chunks (the multi-chunk path).

use std::io::{BufReader, Cursor};

use serde_json::{Value, json};
use webauthn_mcp::apps::mcp::{serve, transport::MAX_MESSAGE_BYTES};

use crate::harness::{
    GET_CONFIG, INVALID_REQUEST, Outcome, PARSE_ERROR, classify, new_server, padding,
};

const DISCOVER: &str = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover"}"#;
const READER_CAPACITY: usize = 4096;

fn serve_bytes(input: Vec<u8>) -> Vec<Value> {
    let mut server = new_server();
    let mut reader = BufReader::with_capacity(READER_CAPACITY, Cursor::new(input));
    let mut out = Vec::new();
    serve(&mut server, &mut reader, &mut out).unwrap();
    std::str::from_utf8(&out)
        .unwrap()
        .lines()
        .map(|l| {
            serde_json::from_str(l).unwrap_or_else(|e| panic!("non-JSON output line {l:?}: {e}"))
        })
        .collect()
}

fn serve_lines(input: String) -> Vec<Value> {
    serve_bytes(input.into_bytes())
}

fn is_discover_answer(reply: &Value) -> bool {
    reply["result"]["supportedVersions"].is_array()
}

/// `DISCOVER` padded with trailing whitespace to exactly `total` bytes.
fn padded_discover(total: usize) -> String {
    format!("{DISCOVER}{}", " ".repeat(total - DISCOVER.len()))
}

fn oversized_tool_call() -> String {
    json!({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {
            "name": GET_CONFIG,
            "arguments": { "padding": padding(MAX_MESSAGE_BYTES) },
            "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
        }
    })
    .to_string()
}

#[test]
fn tool_call_over_the_transport_limit_is_rejected_and_the_next_request_is_served() {
    let oversized = oversized_tool_call();
    assert!(oversized.len() > MAX_MESSAGE_BYTES);

    let replies = serve_lines(format!("{oversized}\n{DISCOVER}\n"));

    assert_eq!(replies.len(), 2, "an error line, then the discover answer");
    assert_eq!(
        classify(&replies[0]),
        Outcome::RpcError(INVALID_REQUEST),
        "{}",
        replies[0]
    );
    assert!(
        replies[0]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("too large")
    );
    assert_eq!(
        replies[0]["id"],
        Value::Null,
        "the id of an unparsed message is null"
    );
    assert!(is_discover_answer(&replies[1]), "{}", replies[1]);
}

#[test]
fn message_of_exactly_the_limit_is_accepted() {
    let replies = serve_lines(format!("{}\n", padded_discover(MAX_MESSAGE_BYTES)));

    assert_eq!(replies.len(), 1);
    assert!(is_discover_answer(&replies[0]), "{}", replies[0]);
}

#[test]
fn message_one_byte_over_the_limit_is_rejected() {
    let replies = serve_lines(format!(
        "{}\n{DISCOVER}\n",
        padded_discover(MAX_MESSAGE_BYTES + 1)
    ));

    assert_eq!(replies.len(), 2);
    assert_eq!(classify(&replies[0]), Outcome::RpcError(INVALID_REQUEST));
    assert!(is_discover_answer(&replies[1]));
}

#[test]
fn unterminated_oversized_final_line_is_rejected_without_panic() {
    let replies = serve_lines(format!("{DISCOVER}\n{}", "x".repeat(MAX_MESSAGE_BYTES + 1)));

    assert_eq!(replies.len(), 2);
    assert!(is_discover_answer(&replies[0]));
    assert_eq!(classify(&replies[1]), Outcome::RpcError(INVALID_REQUEST));
}

#[test]
fn unterminated_final_line_at_the_limit_is_still_answered() {
    let replies = serve_lines(padded_discover(MAX_MESSAGE_BYTES));

    assert_eq!(replies.len(), 1);
    assert!(is_discover_answer(&replies[0]), "{}", replies[0]);
}

#[test]
fn consecutive_oversized_lines_each_get_an_error_and_do_not_wedge_the_reader() {
    let huge = "y".repeat(MAX_MESSAGE_BYTES + 5);

    let replies = serve_lines(format!("{huge}\n{huge}\n{huge}\n{DISCOVER}\n"));

    assert_eq!(replies.len(), 4);
    for reply in &replies[..3] {
        assert_eq!(classify(reply), Outcome::RpcError(INVALID_REQUEST));
    }
    assert!(is_discover_answer(&replies[3]));
}

#[test]
fn malformed_utf8_line_gets_a_parse_error_and_the_stream_continues() {
    let mut input: Vec<u8> = vec![0xff, 0xfe, 0xfd, b'\n'];
    input.extend_from_slice(DISCOVER.as_bytes());
    input.push(b'\n');

    let replies = serve_bytes(input);

    assert_eq!(replies.len(), 2);
    assert_eq!(classify(&replies[0]), Outcome::RpcError(PARSE_ERROR));
    assert!(is_discover_answer(&replies[1]));
}

#[test]
fn deeply_nested_json_within_the_size_limit_is_a_parse_error() {
    // server.rs parses every line with `serde_json::from_str::<Value>`, whose 128-level
    // recursion limit yields an `Err` that is reported as -32700 (not a panic, not -32603).
    let depth = 5_000;
    let nested = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
    let line = format!(
        r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"{GET_CONFIG}","arguments":{{"a":{nested}}}}}}}"#
    );

    let replies = serve_lines(format!("{line}\n{DISCOVER}\n"));

    assert_eq!(replies.len(), 2);
    assert_eq!(
        classify(&replies[0]),
        Outcome::RpcError(PARSE_ERROR),
        "{}",
        replies[0]
    );
    assert!(is_discover_answer(&replies[1]));
}
