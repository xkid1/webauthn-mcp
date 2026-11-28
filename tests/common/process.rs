//! Drives the real `webauthn-mcp` process over stdio exactly like an MCP client: one JSON-RPC
//! message per line on stdin/stdout, logs on stderr.
//!
//! The command is `CARGO_BIN_EXE_webauthn-mcp` unless `WEBAUTHN_MCP_CMD` holds a
//! whitespace-split command line (a release binary, or `docker run --rm -i -e WEBAUTHN_RP_ID
//! ... image`). Configuration always travels in `WEBAUTHN_*` environment variables set on the
//! child process; every inherited `WEBAUTHN_*` variable is removed first, so a developer's shell
//! cannot change a test.
//!
//! Safety nets: every read has a timeout and fails with the captured stderr (never hangs), every
//! stdout line must be a valid JSON-RPC 2.0 message, and the child is killed and reaped on drop.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{MCP_MODERN_VERSION, ORIGIN, RP_ID};

/// How long any single read or wait may take before the test fails.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// Every tool the server must list, in no particular order.
pub const EXPECTED_TOOLS: [&str; 10] = [
    "webauthn_generate_registration_options",
    "webauthn_verify_registration",
    "webauthn_generate_authentication_options",
    "webauthn_verify_authentication",
    "webauthn_list_credentials",
    "webauthn_delete_credential",
    "webauthn_inspect",
    "webauthn_android_origin",
    "webauthn_build_asset_links",
    "webauthn_get_config",
];

/// The command line that starts the server under test.
pub fn command_line() -> Vec<String> {
    let mut command = match std::env::var("WEBAUTHN_MCP_CMD") {
        Ok(cmd) if !cmd.trim().is_empty() => cmd.split_whitespace().map(str::to_owned).collect(),
        _ => vec![env!("CARGO_BIN_EXE_webauthn-mcp").to_owned()],
    };
    // Some tests run the server from a temporary working directory. Keep relative executable
    // paths (for example `target/release/webauthn-mcp` in CI) anchored to the repository root.
    // Bare commands such as `docker` still resolve through PATH.
    if let Some(executable) = command.first_mut() {
        let path = std::path::Path::new(executable);
        if path.is_relative() && path.components().count() > 1 {
            *executable = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(path)
                .to_string_lossy()
                .into_owned();
        }
    }
    command
}

/// Whether the server runs somewhere other than the cargo-built binary (release binary, Docker).
pub fn uses_external_command() -> bool {
    std::env::var("WEBAUTHN_MCP_CMD").is_ok_and(|c| !c.trim().is_empty())
}

/// Tests that read or write host files (credentials file, config file) cannot run against a
/// container unless the runner mounted them and opted in with `WEBAUTHN_MCP_E2E_HOST_FILES=1`.
/// Prints a note and returns `false` when the test must be skipped.
pub fn host_files_available(test: &str) -> bool {
    let opted_in = std::env::var("WEBAUTHN_MCP_E2E_HOST_FILES").is_ok_and(|v| v == "1");
    if uses_external_command() && !opted_in {
        println!(
            "SKIPPED {test}: needs host files and WEBAUTHN_MCP_CMD is set \
             (set WEBAUTHN_MCP_E2E_HOST_FILES=1 to run it)"
        );
        return false;
    }
    true
}

/// A unique temp directory, removed on drop.
pub struct TempDir(pub std::path::PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        let nonce = crate::common::random_hex(8);
        let dir = std::env::temp_dir().join(format!("webauthn-mcp-{label}-{nonce}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn join(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }

    /// `join(name)` as a string (for env values and arguments).
    pub fn path_str(&self, name: &str) -> String {
        self.join(name).display().to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Environment and arguments for one server process.
#[derive(Debug, Clone)]
pub struct ServerOptions {
    env: BTreeMap<String, String>,
    args: Vec<String>,
    cwd: Option<std::path::PathBuf>,
}

impl ServerOptions {
    /// `rpId`, `rpName` and `origins` for `example.com`, nothing else.
    pub fn new() -> Self {
        Self::bare()
            .env("WEBAUTHN_RP_ID", RP_ID)
            .env("WEBAUTHN_RP_NAME", "Example")
            .env("WEBAUTHN_ORIGINS", ORIGIN)
    }

    /// No configuration at all.
    pub fn bare() -> Self {
        Self {
            env: BTreeMap::new(),
            args: Vec::new(),
            cwd: None,
        }
    }

    #[must_use]
    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.env.insert(key.to_owned(), value.to_owned());
        self
    }

    #[must_use]
    pub fn arg(mut self, arg: &str) -> Self {
        self.args.push(arg.to_owned());
        self
    }

    /// Run the process in `dir` (relative paths in the configuration resolve against it).
    #[must_use]
    pub fn cwd(mut self, dir: &std::path::Path) -> Self {
        self.cwd = Some(dir.to_path_buf());
        self
    }

    fn command(&self) -> Command {
        let line = command_line();
        let mut cmd = Command::new(&line[0]);
        cmd.args(&line[1..]).args(&self.args);
        for (key, _) in std::env::vars() {
            if key.starts_with("WEBAUTHN_") {
                cmd.env_remove(key);
            }
        }
        cmd.envs(&self.env);
        if let Some(dir) = &self.cwd {
            cmd.current_dir(dir);
        }
        cmd
    }
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// What a short-lived invocation (`--help`, `--check-config`, a bad config) produced.
#[derive(Debug)]
pub struct CliRun {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CliRun {
    /// stdout and stderr together (help and version go to stderr).
    pub fn output(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

/// Run the server once with no stdin and wait (bounded) for it to exit.
pub fn run_cli(options: &ServerOptions) -> CliRun {
    let mut child = options
        .command()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the process did not exit within {TIMEOUT:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let read = |pipe: Option<&mut dyn Read>| {
        let mut text = String::new();
        if let Some(pipe) = pipe {
            pipe.read_to_string(&mut text).unwrap();
        }
        text
    };
    CliRun {
        code: status.code(),
        stdout: read(child.stdout.as_mut().map(|p| p as &mut dyn Read)),
        stderr: read(child.stderr.as_mut().map(|p| p as &mut dyn Read)),
    }
}

/// How a finished server process ended.
#[derive(Debug)]
pub struct Finished {
    pub status: ExitStatus,
    pub stderr: String,
}

/// A tool-call reply (`result` of `tools/call`).
#[derive(Debug, Clone)]
pub struct ToolReply {
    pub raw: Value,
}

impl ToolReply {
    pub fn is_error(&self) -> bool {
        self.raw["result"]["isError"] == json!(true)
    }

    /// `structuredContent` of a successful call; panics with the whole reply otherwise.
    pub fn ok(&self) -> Value {
        assert!(
            self.raw["result"]["isError"] == json!(false)
                && self.raw["result"]["structuredContent"].is_object(),
            "expected a successful tool result: {}",
            self.raw
        );
        self.raw["result"]["structuredContent"].clone()
    }

    /// The error code of a failed call; panics when the call succeeded.
    pub fn code(&self) -> String {
        assert!(self.is_error(), "expected a tool error: {}", self.raw);
        self.raw["result"]["structuredContent"]["error"]["code"]
            .as_str()
            .unwrap_or_else(|| panic!("tool error without a code: {}", self.raw))
            .to_owned()
    }

    pub fn message(&self) -> String {
        assert!(self.is_error(), "expected a tool error: {}", self.raw);
        self.raw["result"]["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap_or_else(|| panic!("tool error without a message: {}", self.raw))
            .to_owned()
    }

    /// Assert a tool error with `code` and return its message.
    pub fn expect_error(&self, code: &str) -> String {
        assert_eq!(self.code(), code, "{}", self.raw);
        self.message()
    }
}

/// A running server process and the client side of its stdio session.
pub struct Client {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    stderr: Arc<Mutex<Vec<u8>>>,
    readers: Vec<JoinHandle<()>>,
    next_id: u64,
    reaped: bool,
    /// Server-initiated notifications seen so far (messages with a method and no id).
    pub notifications: Vec<Value>,
}

impl Client {
    pub fn spawn(options: &ServerOptions) -> Self {
        let mut child = options
            .command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let mut stderr_pipe = child.stderr.take().unwrap();
        let (tx, lines) = channel();
        let mut readers = vec![std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut buf = Vec::new();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf)
                            .trim_end_matches('\n')
                            .to_owned();
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                }
            }
        })];
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&stderr);
        readers.push(std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stderr_pipe.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&chunk[..n]);
            }
        }));
        Self {
            child,
            stdin,
            lines,
            stderr,
            readers,
            next_id: 0,
            reaped: false,
            notifications: Vec::new(),
        }
    }

    /// Start the default server (`example.com`).
    pub fn start() -> Self {
        Self::spawn(&ServerOptions::new())
    }

    /// Everything the server has written to stderr so far.
    pub fn stderr_so_far(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned()
    }

    #[allow(
        clippy::panic,
        reason = "a failed e2e step must stop the test and show stderr"
    )]
    fn fail(&self, what: &str) -> ! {
        panic!("{what}\n--- server stderr ---\n{}", self.stderr_so_far());
    }

    fn check_line(&self, line: &str) -> Value {
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| self.fail(&format!("stdout line is not JSON ({e}): {line:?}")));
        let Some(msg) = value.as_object() else {
            self.fail(&format!("stdout line is not a JSON object: {line}"));
        };
        if msg.get("jsonrpc") != Some(&json!("2.0")) {
            self.fail(&format!("stdout line without jsonrpc \"2.0\": {line}"));
        }
        let has_id = msg.contains_key("id");
        let outcomes =
            usize::from(msg.contains_key("result")) + usize::from(msg.contains_key("error"));
        let valid = if msg.contains_key("method") {
            !has_id && outcomes == 0
        } else {
            has_id && outcomes == 1
        };
        if !valid {
            self.fail(&format!(
                "stdout line is not a valid JSON-RPC message: {line}"
            ));
        }
        let malformed_error = msg
            .get("error")
            .is_some_and(|err| !(err["code"].is_i64() && err["message"].is_string()));
        if malformed_error {
            self.fail(&format!(
                "JSON-RPC error without integer code and message: {line}"
            ));
        }
        value
    }

    /// The next stdout line, validated, or `None` when nothing arrives within `timeout`.
    pub fn try_read(&mut self, timeout: Duration) -> Option<Value> {
        match self.lines.recv_timeout(timeout) {
            Ok(line) => Some(self.check_line(&line)),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => self.fail("the server closed stdout"),
        }
    }

    /// The next response (a message with an id); notifications are collected on the way.
    pub fn read_response(&mut self) -> Value {
        loop {
            let Some(msg) = self.try_read(TIMEOUT) else {
                self.fail(&format!("no response within {TIMEOUT:?}"));
            };
            if msg.get("id").is_none() {
                self.notifications.push(msg);
                continue;
            }
            return msg;
        }
    }

    pub fn send_raw(&mut self, line: &str) {
        let Some(stdin) = self.stdin.as_mut() else {
            self.fail("stdin is already closed");
        };
        let result = stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush());
        if let Err(e) = result {
            self.fail(&format!("could not write to the server: {e}"));
        }
    }

    /// Write `line` without the terminating newline (a client that dies mid-line).
    pub fn send_raw_without_newline(&mut self, line: &str) {
        let Some(stdin) = self.stdin.as_mut() else {
            self.fail("stdin is already closed");
        };
        if let Err(e) = stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.flush())
        {
            self.fail(&format!("could not write to the server: {e}"));
        }
    }

    /// Write raw bytes (for input that is not valid UTF-8).
    pub fn send_bytes(&mut self, bytes: &[u8]) {
        let Some(stdin) = self.stdin.as_mut() else {
            self.fail("stdin is already closed");
        };
        if let Err(e) = stdin.write_all(bytes).and_then(|()| stdin.flush()) {
            self.fail(&format!("could not write to the server: {e}"));
        }
    }

    pub fn send(&mut self, message: &Value) {
        self.send_raw(&message.to_string());
    }

    /// Send a notification (no id); the server must not answer it.
    pub fn notify(&mut self, method: &str, params: &Value) {
        self.send(&json!({ "jsonrpc": "2.0", "method": method, "params": params }));
    }

    /// Request with an explicit id; returns the raw reply, asserting the id matches.
    pub fn request_with_id(&mut self, id: &Value, method: &str, params: &Value) -> Value {
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        let reply = self.read_response();
        if &reply["id"] != id {
            self.fail(&format!(
                "reply id {} does not match request id {id}: {reply}",
                reply["id"]
            ));
        }
        reply
    }

    fn fresh_id(&mut self) -> Value {
        self.next_id += 1;
        json!(self.next_id)
    }

    /// A request without `_meta` (legacy era, after `initialize`).
    pub fn request(&mut self, method: &str, params: &Value) -> Value {
        let id = self.fresh_id();
        self.request_with_id(&id, method, params)
    }

    /// A modern-era request: the protocol version travels in `_meta`.
    pub fn modern(&mut self, method: &str, params: &Value) -> Value {
        let mut params = params.clone();
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": MCP_MODERN_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {}
        });
        self.request(method, &params)
    }

    /// Legacy handshake: `initialize` then `notifications/initialized`. Returns the result.
    pub fn initialize_legacy(&mut self, version: &str) -> Value {
        let reply = self.request(
            "initialize",
            &json!({
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": { "name": "e2e-client", "version": "0" }
            }),
        );
        self.notify("notifications/initialized", &json!({}));
        reply["result"].clone()
    }

    /// Modern-era `tools/call`; the raw JSON-RPC reply.
    pub fn tool_rpc(&mut self, name: &str, arguments: &Value) -> Value {
        self.modern(
            "tools/call",
            &json!({ "name": name, "arguments": arguments }),
        )
    }

    /// Modern-era `tools/call` that must produce a tool result (success or `isError`).
    pub fn tool(&mut self, name: &str, arguments: &Value) -> ToolReply {
        let reply = self.tool_rpc(name, arguments);
        if reply.get("result").is_none() {
            self.fail(&format!("{name}: expected a tool result, got {reply}"));
        }
        ToolReply { raw: reply }
    }

    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }

    /// Wait for the process to exit; fails (with stderr) after `timeout`.
    pub fn wait_exit(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                self.reaped = true;
                return status;
            }
            if Instant::now() >= deadline {
                self.fail(&format!("the server did not exit within {timeout:?}"));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Kill the process (the client crashed or was closed) and reap it.
    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.reaped = true;
    }

    /// Close stdin, require a clean exit within `timeout`, validate any stdout the test did not
    /// read, and return the exit status with the complete stderr.
    pub fn finish(mut self, timeout: Duration) -> Finished {
        self.close_stdin();
        let status = self.wait_exit(timeout);
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
        let mut unread = Vec::new();
        while let Ok(line) = self.lines.try_recv() {
            unread.push(line);
        }
        for line in &unread {
            self.check_line(line);
        }
        if !unread.is_empty() {
            self.fail(&format!("the test left unread server output: {unread:?}"));
        }
        Finished {
            status,
            stderr: self.stderr_so_far(),
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        self.stdin = None;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
