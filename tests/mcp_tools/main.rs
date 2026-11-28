//! Table-driven tests for every MCP tool: valid input, missing required fields, wrong types,
//! oversized input, schema enforcement and transport limits. The server must always answer
//! with a well-formed reply and keep serving afterwards.
//!
//! Error convention asserted (see `src/apps/mcp/server.rs`):
//! - bad *arguments* (missing, wrong type, unknown field, over a limit) -> tool result with
//!   `isError: true` and `structuredContent.error.code == "INVALID_INPUT"` (malformed encodings
//!   use `ENCODING_ERROR`); the text content is `"<CODE>: <message>"`;
//! - a malformed *call envelope* (unknown tool, `arguments` not an object) -> JSON-RPC `-32602`;
//! - a message over the transport limit -> JSON-RPC `-32600` "Message too large".
//!
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value
)]

#[path = "../common/mod.rs"]
mod common;

mod cases;
mod enrollment;
mod harness;
mod messages;
mod ownership;
mod policy;
mod revocation;
mod saturation;
mod schema;
mod transport;
mod verification;

use std::collections::BTreeSet;

use serde_json::json;

use harness::{
    COVERED_TOOLS, Case, Category, Fixture, GEN_REG, GET_CONFIG, INTERNAL_ERROR, INVALID_PARAMS,
    LIST, Outcome, VERIFY_REG, call_tool, catalogue, catalogue_names, classify, failures_of,
    invalid_input, new_server, send,
};
use webauthn_mcp::types::CreationOptionsJson;

use common::{Alg, Overrides, SoftAuthenticator};

fn category_failures(category: Category) -> Vec<String> {
    let all = cases::all();
    failures_of(all.iter().filter(|c| c.category == category))
}

fn assert_category(category: Category) {
    let failures = category_failures(category);
    assert!(
        failures.is_empty(),
        "{} {category:?} case(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Catalogue guards
// ---------------------------------------------------------------------------

#[test]
fn catalogue_and_covered_tools_agree() {
    let mut server = new_server();
    let listed: BTreeSet<String> = catalogue_names(&mut server).into_iter().collect();
    let covered: BTreeSet<String> = COVERED_TOOLS.iter().map(|s| (*s).to_owned()).collect();

    let untested: Vec<_> = listed.difference(&covered).collect();
    let stale: Vec<_> = covered.difference(&listed).collect();
    assert!(
        untested.is_empty(),
        "tools in tools/list without tests (add them to COVERED_TOOLS, cases/ and schema.rs samples): {untested:?}"
    );
    assert!(
        stale.is_empty(),
        "COVERED_TOOLS names tools missing from tools/list: {stale:?}"
    );
}

#[test]
fn every_tool_has_a_case_in_each_applicable_category() {
    let mut server = new_server();
    let all = cases::all();
    let mut gaps = Vec::new();
    for tool in catalogue(&mut server) {
        let name = tool["name"].as_str().unwrap();
        let schema = &tool["inputSchema"];
        let has_fields = schema["properties"]
            .as_object()
            .is_some_and(|p| !p.is_empty());
        let has_required =
            schema.get("required").is_some() || schema.get("minProperties").is_some();
        let mut needed = vec![Category::Valid, Category::Envelope];
        if has_fields {
            needed.extend([Category::WrongType, Category::Oversized]);
        }
        if has_required {
            needed.push(Category::Missing);
        }
        for category in needed {
            if !all.iter().any(|c| c.tool == name && c.category == category) {
                gaps.push(format!("{name}: no {category:?} case"));
            }
        }
    }
    assert!(gaps.is_empty(), "missing coverage:\n{}", gaps.join("\n"));
}

#[test]
fn every_case_targets_a_listed_tool() {
    let mut server = new_server();
    let listed: BTreeSet<String> = catalogue_names(&mut server).into_iter().collect();
    for c in cases::all() {
        assert!(
            listed.contains(c.tool),
            "case [{} / {}] names an unlisted tool",
            c.tool,
            c.label
        );
    }
}

// ---------------------------------------------------------------------------
// Per-category behaviour
// ---------------------------------------------------------------------------

#[test]
fn valid_input_succeeds_for_every_tool() {
    assert_category(Category::Valid);
}

#[test]
fn missing_required_fields_are_invalid_input_for_every_tool() {
    assert_category(Category::Missing);
}

#[test]
fn wrong_types_and_enum_values_are_invalid_input_for_every_tool() {
    assert_category(Category::WrongType);
}

#[test]
fn oversized_and_out_of_range_inputs_are_clear_errors_for_every_tool() {
    assert_category(Category::Oversized);
}

#[test]
fn envelope_abuse_is_rejected_for_every_tool() {
    assert_category(Category::Envelope);
}

#[test]
fn inputs_without_a_documented_limit_are_handled_gracefully() {
    assert_category(Category::Resilience);
}

// ---------------------------------------------------------------------------
// Envelope and message conventions
// ---------------------------------------------------------------------------

#[test]
fn invalid_argument_error_has_the_stable_code_and_a_code_prefixed_text() {
    let mut fx = Fixture::new();

    let r = call_tool(&mut fx.server, GEN_REG, json!({ "user": { "name": 42 } }));

    let error = &r["result"]["structuredContent"]["error"];
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(error["code"], invalid_input().as_str());
    assert_ne!(error["message"].as_str().unwrap(), "");
    assert_eq!(
        r["result"]["content"][0]["text"],
        format!(
            "{}: {}",
            error["code"].as_str().unwrap(),
            error["message"].as_str().unwrap()
        ),
        "the text content mirrors the structured error as `CODE: message`"
    );
}

#[test]
fn unknown_tool_is_a_protocol_error_naming_the_tool() {
    let mut server = new_server();

    let r = call_tool(&mut server, "webauthn_rm_rf", json!({}));

    assert_eq!(classify(&r), Outcome::RpcError(INVALID_PARAMS));
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("webauthn_rm_rf")
    );
}

#[test]
fn tool_call_without_a_string_name_is_a_protocol_error() {
    let mut server = new_server();

    let missing = send(&mut server, 3, "tools/call", json!({ "arguments": {} }));
    let numeric = send(
        &mut server,
        4,
        "tools/call",
        json!({ "name": 5, "arguments": {} }),
    );

    assert_eq!(classify(&missing), Outcome::RpcError(INVALID_PARAMS));
    assert_eq!(classify(&numeric), Outcome::RpcError(INVALID_PARAMS));
}

#[test]
fn omitted_arguments_are_treated_as_an_empty_object() {
    let mut server = new_server();

    let no_required = send(&mut server, 3, "tools/call", json!({ "name": GET_CONFIG }));
    let required = send(&mut server, 4, "tools/call", json!({ "name": GEN_REG }));

    assert_eq!(classify(&no_required), Outcome::Success);
    assert_eq!(
        classify(&required),
        Outcome::ToolError(invalid_input().as_str().into())
    );
}

// ---------------------------------------------------------------------------
// Resilience
// ---------------------------------------------------------------------------

#[test]
fn one_server_survives_every_bad_call_in_sequence_and_still_completes_a_lifecycle() {
    let mut fx = Fixture::new();
    let mut failures = Vec::new();
    for c in cases::all()
        .iter()
        .filter(|c| c.category != Category::Valid)
    {
        let args = (c.args)(&fx);
        let outcome = classify(&call_tool(&mut fx.server, c.tool, args));
        if matches!(
            outcome,
            Outcome::Malformed(_) | Outcome::RpcError(INTERNAL_ERROR)
        ) {
            failures.push(format!("[{} / {}] {outcome:?}", c.tool, c.label));
        }
        let probe = classify(&call_tool(&mut fx.server, GET_CONFIG, json!({})));
        if probe != Outcome::Success {
            failures.push(format!(
                "[{} / {}] follow-up get_config gave {probe:?}",
                c.tool, c.label
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // Abusive calls that reach verification consume their ceremony by design, so run a fresh
    // full registration to prove the server is still fully functional.
    // Some earlier calls in the table may legitimately have stored a credential.
    let count_of = |fx: &mut Fixture| {
        let listed = call_tool(&mut fx.server, LIST, json!({}));
        listed["result"]["structuredContent"]["count"]
            .as_u64()
            .unwrap()
    };
    let before = count_of(&mut fx);
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = call_tool(
        &mut fx.server,
        GEN_REG,
        json!({ "user": { "name": "dave@example.com" } }),
    );
    let started = started["result"]["structuredContent"].clone();
    let options: CreationOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let response = auth.register(&options, &Overrides::default());
    let args = json!({
        "ceremonyId": started["ceremonyId"],
        "response": serde_json::to_value(response).unwrap()
    });
    let done = call_tool(&mut fx.server, VERIFY_REG, args);
    assert_eq!(classify(&done), Outcome::Success, "{done}");
    assert_eq!(done["result"]["structuredContent"]["stored"], true);
    assert_eq!(count_of(&mut fx), before + 1);
}

#[test]
fn rejected_calls_do_not_change_server_state() {
    let mut fx = Fixture::new();
    let all: Vec<Case> = cases::all();
    for c in all
        .iter()
        .filter(|c| matches!(c.category, Category::Missing | Category::WrongType))
    {
        let args = (c.args)(&fx);
        let _ = call_tool(&mut fx.server, c.tool, args);
    }
    let listed = call_tool(&mut fx.server, LIST, json!({}));
    assert_eq!(
        listed["result"]["structuredContent"]["count"], 0,
        "invalid calls must not store credentials"
    );
}
