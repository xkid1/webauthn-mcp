//! Smoke test: does the real `webauthn-mcp` binary start, answer the MCP handshake and exit
//! cleanly? Fast (about a second) and meant to run first in CI.
//!
//! Run it:
//! ```text
//! cargo test --locked --test smoke
//! ```
//! Against a release binary:
//! ```text
//! cargo build --release --locked
//! WEBAUTHN_MCP_CMD=target/release/webauthn-mcp cargo test --locked --test smoke
//! ```
//! Against the Docker image (configuration travels in `WEBAUTHN_*` variables that the harness
//! sets on the `docker` process; `-e VAR` without a value inherits them). Tests that need host
//! files are skipped with a printed note unless `WEBAUTHN_MCP_E2E_HOST_FILES=1`:
//! ```text
//! WEBAUTHN_MCP_CMD="docker run --rm -i -e WEBAUTHN_RP_ID -e WEBAUTHN_RP_NAME \
//!   -e WEBAUTHN_ORIGINS ghcr.io/xkid1/webauthn-mcp:test" cargo test --locked --test smoke
//! ```
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::print_stdout
)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::process::{Client, EXPECTED_TOOLS, ServerOptions, host_files_available, run_cli};
use serde_json::{Value, json};

const LEGACY_VERSION: &str = "2025-11-25";
const MODERN_VERSION: &str = "2026-07-28";

fn tool_names(tools: &Value) -> BTreeSet<String> {
    tools
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

fn expected_tools() -> BTreeSet<String> {
    EXPECTED_TOOLS.iter().map(|t| (*t).to_owned()).collect()
}

/// Every `WEBAUTHN_*` variable named in the configuration loader (read from the source).
fn env_vars_read_by_the_binary() -> BTreeSet<String> {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/apps/server_side/config.rs");
    let source = std::fs::read_to_string(path).unwrap();
    source
        .split("env(\"")
        .skip(1)
        .filter_map(|chunk| chunk.split('"').next())
        .filter(|name| name.starts_with("WEBAUTHN_"))
        .map(str::to_owned)
        .collect()
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

#[test]
fn version_flag_prints_the_name_and_cargo_version_and_exits_zero() {
    let run = run_cli(&ServerOptions::bare().arg("--version"));

    assert_eq!(run.code, Some(0), "{run:?}");
    assert!(run.stdout.contains("webauthn-mcp"), "{run:?}");
    assert!(run.stdout.contains(env!("CARGO_PKG_VERSION")), "{run:?}");
    assert_eq!(run.stderr, "", "version is not an error: nothing on stderr");
}

#[test]
fn short_version_flag_matches_the_long_one() {
    let long = run_cli(&ServerOptions::bare().arg("--version"));
    let short = run_cli(&ServerOptions::bare().arg("-V"));

    assert_eq!(short.code, Some(0));
    assert_eq!(short.output(), long.output());
}

#[test]
fn help_exits_zero_and_lists_every_environment_variable_the_binary_reads() {
    let vars = env_vars_read_by_the_binary();
    assert!(
        vars.len() >= 15,
        "the scan found too few variables: {vars:?}"
    );

    let run = run_cli(&ServerOptions::bare().arg("--help"));

    assert_eq!(run.code, Some(0), "{run:?}");
    let help = run.stdout.clone();
    let missing: Vec<_> = vars.iter().filter(|v| !help.contains(v.as_str())).collect();
    assert!(
        missing.is_empty(),
        "--help does not mention {missing:?}:\n{help}"
    );
    for flag in ["--config", "--check-config", "--help", "--version"] {
        assert!(
            help.contains(flag),
            "--help does not mention {flag}:\n{help}"
        );
    }
}

#[test]
fn help_goes_to_stdout_and_leaves_stderr_empty() {
    // Help and version are requested output, so they go to stdout (`webauthn-mcp --help | less`
    // works); only errors and logs use stderr.
    let run = run_cli(&ServerOptions::bare().arg("--help"));

    assert!(run.stdout.contains("USAGE"), "{run:?}");
    assert_eq!(run.stderr, "");
}

#[test]
fn check_config_with_environment_only_exits_zero_and_prints_the_resolved_summary() {
    let run = run_cli(&ServerOptions::new().arg("--check-config"));

    assert_eq!(run.code, Some(0), "{run:?}");
    assert_eq!(run.stdout, "", "stdout must stay clean");
    assert!(
        run.stderr.contains("\"rpId\": \"example.com\""),
        "{}",
        run.stderr
    );
}

#[test]
fn check_config_with_the_shipped_example_file_exits_zero() {
    if !host_files_available("check_config_with_the_shipped_example_file_exits_zero") {
        return;
    }
    let example =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/config.example.json");
    let scratch = common::process::TempDir::new("smoke-cfg");

    let run = run_cli(
        &ServerOptions::bare()
            .cwd(&scratch.0)
            .arg("--check-config")
            .arg("--config")
            .arg(&example.display().to_string()),
    );

    assert_eq!(run.code, Some(0), "{run:?}");
    assert!(run.stderr.contains("example.com"), "{}", run.stderr);
    assert!(
        !scratch.join("webauthn-credentials.json").exists(),
        "--check-config must not create the credentials file"
    );
    assert!(
        std::fs::read_dir(&scratch.0).unwrap().next().is_none(),
        "--check-config must not write anything"
    );
}

#[test]
fn missing_configuration_exits_78_with_a_message_on_stderr() {
    let run = run_cli(&ServerOptions::bare());

    assert_eq!(run.code, Some(78), "{run:?}");
    assert_eq!(run.stdout, "");
    assert!(run.stderr.contains("configuration error"), "{}", run.stderr);
}

#[test]
fn invalid_configuration_value_exits_78_and_names_the_variable() {
    let run = run_cli(&ServerOptions::new().env("WEBAUTHN_TIMEOUT_MS", "not-a-number"));

    assert_eq!(run.code, Some(78), "{run:?}");
    assert_eq!(run.stdout, "");
    assert!(run.stderr.contains("WEBAUTHN_TIMEOUT_MS"), "{}", run.stderr);
}

#[test]
fn unknown_argument_exits_2_and_shows_the_usage() {
    let run = run_cli(&ServerOptions::new().arg("--definitely-not-an-option"));

    assert_eq!(run.code, Some(2), "{run:?}");
    assert_eq!(run.stdout, "");
    assert!(run.stderr.contains("Unknown argument"), "{}", run.stderr);
    assert!(run.stderr.contains("USAGE"), "{}", run.stderr);
}

#[test]
fn config_flag_without_a_path_exits_2() {
    let run = run_cli(&ServerOptions::new().arg("--config"));

    assert_eq!(run.code, Some(2), "{run:?}");
}

// ---------------------------------------------------------------------------
// Handshake and session
// ---------------------------------------------------------------------------

#[test]
fn legacy_handshake_then_every_basic_request_works_and_stdin_eof_exits_zero() {
    let mut client = Client::start();

    let init = client.initialize_legacy(LEGACY_VERSION);
    assert_eq!(init["protocolVersion"], LEGACY_VERSION);
    assert_eq!(init["serverInfo"]["name"], "webauthn-mcp");
    assert_eq!(init["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(init["capabilities"]["tools"].is_object());
    assert!(init["instructions"].as_str().unwrap().contains("webauthn_"));

    let ping = client.request("ping", &json!({}));
    assert_eq!(ping["result"], json!({}));

    let tools = client.request("tools/list", &json!({}));
    let list = &tools["result"]["tools"];
    assert_eq!(tool_names(list), expected_tools());
    for tool in list.as_array().unwrap() {
        assert_eq!(tool["inputSchema"]["type"], "object", "{}", tool["name"]);
        assert!(
            !tool["description"].as_str().unwrap().is_empty(),
            "{}",
            tool["name"]
        );
    }

    let resources = client.request("resources/list", &json!({}));
    let uris: BTreeSet<&str> = resources["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert_eq!(
        uris,
        BTreeSet::from([
            "webauthn://config",
            "webauthn://error-codes",
            "webauthn://guide"
        ])
    );
    let config = client.request("resources/read", &json!({ "uri": "webauthn://config" }));
    let text = config["result"]["contents"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["rpId"], "example.com");

    let called = client.request(
        "tools/call",
        &json!({ "name": "webauthn_get_config", "arguments": {} }),
    );
    assert_eq!(called["result"]["isError"], false, "{called}");
    assert_eq!(called["result"]["structuredContent"]["rpId"], "example.com");

    let finished = client.finish(Duration::from_secs(2));
    assert!(finished.status.success(), "{:?}", finished.status);
    assert!(!finished.stderr.contains("panicked"), "{}", finished.stderr);
}

#[test]
fn modern_session_without_initialize_serves_discover_tools_and_resources() {
    let mut client = Client::start();

    let discover = client.request("server/discover", &json!({}));
    let versions = discover["result"]["supportedVersions"].as_array().unwrap();
    assert!(versions.contains(&json!(MODERN_VERSION)), "{discover}");
    assert!(versions.contains(&json!(LEGACY_VERSION)), "{discover}");

    let tools = client.modern("tools/list", &json!({}));
    assert_eq!(tool_names(&tools["result"]["tools"]), expected_tools());
    assert_eq!(tools["result"]["resultType"], "complete");

    let called = client.tool("webauthn_get_config", &json!({}));
    assert_eq!(called.ok()["rpId"], "example.com");

    let finished = client.finish(Duration::from_secs(2));
    assert!(finished.status.success());
    assert!(!finished.stderr.contains("panicked"), "{}", finished.stderr);
}

#[test]
fn startup_banner_goes_to_stderr_and_names_the_rp_id() {
    let mut client = Client::start();
    client.modern("tools/list", &json!({}));

    let finished = client.finish(Duration::from_secs(2));

    assert!(
        finished.stderr.contains("ready for rpId \"example.com\""),
        "{}",
        finished.stderr
    );
}

#[test]
fn immediate_stdin_close_exits_zero_without_any_stdout() {
    let client = Client::start();

    let finished = client.finish(Duration::from_secs(2));

    assert!(finished.status.success(), "{:?}", finished.status);
    assert!(!finished.stderr.contains("panicked"), "{}", finished.stderr);
}

// ---------------------------------------------------------------------------
// Startup warnings (operator-facing, on stderr, never on stdout)
// ---------------------------------------------------------------------------

const WARNING: &str = "[webauthn-mcp] warning: ";

#[test]
fn default_start_warns_that_credentials_are_memory_only() {
    if common::process::uses_external_command() {
        println!("SKIPPED: the container image configures a credentials file itself");
        return;
    }
    let client = Client::start();

    let finished = client.finish(Duration::from_secs(2));

    let line = finished
        .stderr
        .lines()
        .find(|l| l.starts_with(WARNING) && l.contains("memory only"))
        .unwrap_or_else(|| panic!("no memory-only warning:\n{}", finished.stderr));
    assert!(line.contains("credentialsFile"), "{line}");
}

#[test]
fn opt_in_weaker_modes_each_get_a_warning_at_start() {
    let client = Client::spawn(
        &ServerOptions::new()
            .env("WEBAUTHN_ALLOW_CALLER_CREDENTIALS", "true")
            .env("WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE", "true"),
    );

    let finished = client.finish(Duration::from_secs(2));

    for needle in ["allowCallerCredentials", "allowExplicitChallenge"] {
        assert!(
            finished
                .stderr
                .lines()
                .any(|l| l.starts_with(WARNING) && l.contains(needle)),
            "no warning about {needle}:\n{}",
            finished.stderr
        );
    }
}

#[test]
fn secure_defaults_do_not_warn_about_the_weaker_modes() {
    let client = Client::start();

    let finished = client.finish(Duration::from_secs(2));

    assert!(
        !finished.stderr.contains("allowCallerCredentials"),
        "{}",
        finished.stderr
    );
    assert!(
        !finished.stderr.contains("allowExplicitChallenge"),
        "{}",
        finished.stderr
    );
}

#[test]
fn check_config_prints_the_same_warnings_on_stderr_and_nothing_on_stdout() {
    let run = run_cli(
        &ServerOptions::new()
            .env("WEBAUTHN_ALLOW_CALLER_CREDENTIALS", "1")
            .env("WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE", "1")
            .arg("--check-config"),
    );

    assert_eq!(run.code, Some(0), "{run:?}");
    assert_eq!(run.stdout, "");
    // The container image sets WEBAUTHN_CREDENTIALS_FILE, so it has no memory-only warning.
    let memory_only = (!common::process::uses_external_command()).then_some("memory only");
    for needle in memory_only
        .into_iter()
        .chain(["allowCallerCredentials", "allowExplicitChallenge"])
    {
        assert!(
            run.stderr
                .lines()
                .any(|l| l.starts_with(WARNING) && l.contains(needle)),
            "no warning about {needle}:\n{}",
            run.stderr
        );
    }
}

#[test]
fn persistent_store_has_no_memory_only_warning() {
    if !host_files_available("persistent_store_has_no_memory_only_warning") {
        return;
    }
    let dir = common::process::TempDir::new("smoke-store");

    let run = run_cli(
        &ServerOptions::new()
            .env(
                "WEBAUTHN_CREDENTIALS_FILE",
                &dir.path_str("credentials.json"),
            )
            .arg("--check-config"),
    );

    assert_eq!(run.code, Some(0), "{run:?}");
    assert!(!run.stderr.contains("memory only"), "{}", run.stderr);
}
