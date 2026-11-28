//! Shared harness: server construction, response classification, the per-case fixture and
//! the `Case` table types.

use serde_json::{Value, json};
use webauthn_mcp::ErrorCode;
use webauthn_mcp::apps::mcp::McpServer;
use webauthn_mcp::apps::server_side::{RelyingParty, resolve};
use webauthn_mcp::types::{CreationOptionsJson, RelyingPartyConfig, RequestOptionsJson};
use webauthn_mcp::utils::{base64url, from_hex};

use crate::common::{self, Alg, Overrides, SoftAuthenticator, base_config, config};

pub const INVALID_PARAMS: i64 = -32602;
pub const INVALID_REQUEST: i64 = -32600;
pub const PARSE_ERROR: i64 = -32700;
pub const INTERNAL_ERROR: i64 = -32603;
/// Comfortably over every documented per-field limit but under the 1 MiB transport limit.
pub const OVERSIZED_FIELD_BYTES: usize = 512 * 1024;

pub const GEN_REG: &str = "webauthn_generate_registration_options";
pub const VERIFY_REG: &str = "webauthn_verify_registration";
pub const GEN_AUTH: &str = "webauthn_generate_authentication_options";
pub const VERIFY_AUTH: &str = "webauthn_verify_authentication";
pub const LIST: &str = "webauthn_list_credentials";
pub const DELETE: &str = "webauthn_delete_credential";
pub const INSPECT: &str = "webauthn_inspect";
pub const ANDROID: &str = "webauthn_android_origin";
pub const ASSET_LINKS: &str = "webauthn_build_asset_links";
pub const GET_CONFIG: &str = "webauthn_get_config";

/// Every tool this suite covers. `catalogue_and_covered_tools_agree` fails loudly when
/// `tools/list` and this list diverge, so a new tool cannot ship without cases.
pub const COVERED_TOOLS: &[&str] = &[
    GEN_REG,
    VERIFY_REG,
    GEN_AUTH,
    VERIFY_AUTH,
    LIST,
    DELETE,
    INSPECT,
    ANDROID,
    ASSET_LINKS,
    GET_CONFIG,
];

pub const FINGERPRINT: &str = "FA:C6:17:45:DC:09:03:78:6F:B9:ED:E6:2A:96:2B:39:9F:73:48:F0:BB:6F:89:9B:83:32:66:75:91:03:3B:9C";

/// The `android:apk-key-hash:` origin that corresponds to [`FINGERPRINT`].
pub fn android_origin_for_fingerprint() -> String {
    let bytes = from_hex(FINGERPRINT).unwrap();
    format!("android:apk-key-hash:{}", base64url::encode(&bytes))
}

pub fn invalid_input() -> ErrorCode {
    ErrorCode::InvalidInput
}

/// A server with the secure defaults (`allowCallerCredentials` off).
pub fn new_server() -> McpServer {
    McpServer::new(RelyingParty::new(config()).unwrap())
}

/// A server whose configuration is the test default adjusted by `adjust`.
pub fn server_with(adjust: impl FnOnce(&mut RelyingPartyConfig)) -> McpServer {
    let mut cfg = base_config();
    adjust(&mut cfg);
    McpServer::new(RelyingParty::new(resolve(cfg).unwrap()).unwrap())
}

/// A server that opted in to caller-supplied credentials (`allowCallerCredentials: true`).
pub fn caller_credentials_server() -> McpServer {
    server_with(|cfg| cfg.allow_caller_credentials = Some(true))
}

/// A server that opted in to caller-held challenges (`allowExplicitChallenge: true`).
pub fn explicit_challenge_server() -> McpServer {
    server_with(|cfg| cfg.allow_explicit_challenge = Some(true))
}

pub fn send(server: &mut McpServer, id: u64, method: &str, params: Value) -> Value {
    common::rpc_send(server, id, method, params)
}

pub fn call_tool(server: &mut McpServer, name: &str, arguments: Value) -> Value {
    send(
        server,
        7,
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    )
}

pub fn catalogue(server: &mut McpServer) -> Vec<Value> {
    let r = send(server, 1, "tools/list", json!({}));
    r["result"]["tools"].as_array().unwrap().clone()
}

pub fn catalogue_names(server: &mut McpServer) -> Vec<String> {
    catalogue(server)
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

pub fn padding(n: usize) -> String {
    "a".repeat(n)
}

/// `base` with `key` replaced (top-level only).
pub fn with(mut base: Value, key: &str, value: Value) -> Value {
    base[key] = value;
    base
}

/// `base` with `base[outer][inner]` replaced.
pub fn with_nested(mut base: Value, outer: &str, inner: &str, value: Value) -> Value {
    base[outer][inner] = value;
    base
}

// ---------------------------------------------------------------------------
// Response classification
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    ToolError(String),
    RpcError(i64),
    Malformed(String),
}

/// Reduce a raw JSON-RPC reply to its convention-level outcome. Replies that are empty or
/// half-formed (error without code or message, `isError` result without text) are `Malformed`.
pub fn classify(resp: &Value) -> Outcome {
    if let Some(err) = resp.get("error") {
        if err["message"].as_str().unwrap_or_default().is_empty() {
            return Outcome::Malformed(format!("rpc error without message: {resp}"));
        }
        return match err["code"].as_i64() {
            Some(code) => Outcome::RpcError(code),
            None => Outcome::Malformed(format!("rpc error without numeric code: {resp}")),
        };
    }
    let Some(result) = resp.get("result") else {
        return Outcome::Malformed(format!("neither result nor error: {resp}"));
    };
    let text = result["content"][0]["text"].as_str().unwrap_or_default();
    match result["isError"].as_bool() {
        Some(false) if result["structuredContent"].is_object() && !text.is_empty() => {
            Outcome::Success
        }
        Some(true) => {
            let error = &result["structuredContent"]["error"];
            let code = error["code"].as_str().unwrap_or_default();
            let message = error["message"].as_str().unwrap_or_default();
            if code.is_empty() || message.is_empty() || text != format!("{code}: {message}") {
                Outcome::Malformed(format!("tool error without code/message/text: {resp}"))
            } else {
                Outcome::ToolError(code.to_owned())
            }
        }
        _ => Outcome::Malformed(format!("unexpected result shape: {resp}")),
    }
}

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

/// Server state a case may need: a started registration, a started sign-in with an explicit
/// credential, and the authenticator that answered both.
pub struct Fixture {
    pub server: McpServer,
    pub auth: SoftAuthenticator,
    pub reg_ceremony: String,
    pub reg_challenge: String,
    pub reg_response: Value,
    pub authn_ceremony: String,
    pub authn_challenge: String,
    pub assertion: Value,
    pub credential: Value,
}

impl Fixture {
    /// The fixture opts in to `allowCallerCredentials` and `allowExplicitChallenge`, because
    /// its sign-in answers a credential the server has never stored and the schema/valid
    /// tables must be able to exercise the whole `credential` and `expectedChallenge`
    /// arguments. Tests of the secure defaults build their own server with [`new_server`].
    pub fn new() -> Self {
        Self::with_server(server_with(|cfg| {
            cfg.allow_caller_credentials = Some(true);
            cfg.allow_explicit_challenge = Some(true);
        }))
    }

    pub fn with_server(mut server: McpServer) -> Self {
        let mut auth = SoftAuthenticator::new(Alg::Es256);

        let started = call_tool(
            &mut server,
            GEN_REG,
            json!({ "user": { "name": "bob@example.com" } }),
        );
        let started = started["result"]["structuredContent"].clone();
        let options: CreationOptionsJson =
            serde_json::from_value(started["options"].clone()).unwrap();
        let reg_response =
            serde_json::to_value(auth.register(&options, &Overrides::default())).unwrap();

        let sign_in = call_tool(&mut server, GEN_AUTH, json!({}));
        let sign_in = sign_in["result"]["structuredContent"].clone();
        let request: RequestOptionsJson =
            serde_json::from_value(sign_in["options"].clone()).unwrap();
        let assertion =
            serde_json::to_value(auth.authenticate(&request, &Overrides::default())).unwrap();
        let credential = json!({
            "id": auth.id(),
            "publicKey": base64url::encode(&auth.cose_public_key),
            "counter": 0
        });

        Self {
            server,
            reg_ceremony: started["ceremonyId"].as_str().unwrap().to_owned(),
            reg_challenge: options.challenge,
            reg_response,
            authn_ceremony: sign_in["ceremonyId"].as_str().unwrap().to_owned(),
            authn_challenge: request.challenge,
            assertion,
            credential,
            auth,
        }
    }

    pub fn verify_registration_args(&self) -> Value {
        json!({ "ceremonyId": self.reg_ceremony, "response": self.reg_response })
    }

    pub fn verify_authentication_args(&self) -> Value {
        json!({
            "ceremonyId": self.authn_ceremony,
            "response": self.assertion,
            "credential": self.credential
        })
    }
}

// ---------------------------------------------------------------------------
// Case tables
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    Valid,
    Missing,
    WrongType,
    Oversized,
    /// Generic call-envelope abuse applied to every tool (non-object `arguments`, unknown field).
    Envelope,
    /// Inputs with no documented limit that must still be handled without protocol failure.
    Resilience,
}

#[derive(Debug, Clone, Copy)]
pub enum Expect {
    Success,
    /// Tool result with `isError: true` and exactly this stable code.
    ToolError(ErrorCode),
    /// Tool result with `isError: true`, any stable code.
    AnyToolError,
    /// JSON-RPC error with this code.
    RpcError(i64),
    /// Any well-formed success or tool error; never a protocol-level failure.
    Handled,
}

/// Extra assertion on a successful call's `structuredContent`.
pub type Check = fn(&Value) -> Result<(), String>;

pub struct Case {
    pub tool: &'static str,
    pub category: Category,
    pub label: &'static str,
    pub expect: Expect,
    pub args: fn(&Fixture) -> Value,
    /// Extra assertion on `structuredContent` for successful calls.
    pub check: Option<Check>,
}

impl Case {
    fn new(
        tool: &'static str,
        category: Category,
        label: &'static str,
        expect: Expect,
        args: fn(&Fixture) -> Value,
    ) -> Self {
        Self {
            tool,
            category,
            label,
            expect,
            args,
            check: None,
        }
    }

    pub fn valid(tool: &'static str, label: &'static str, args: fn(&Fixture) -> Value) -> Self {
        Self::new(tool, Category::Valid, label, Expect::Success, args)
    }

    pub fn missing(tool: &'static str, label: &'static str, args: fn(&Fixture) -> Value) -> Self {
        Self::new(
            tool,
            Category::Missing,
            label,
            Expect::ToolError(invalid_input()),
            args,
        )
    }

    pub fn wrong_type(
        tool: &'static str,
        label: &'static str,
        args: fn(&Fixture) -> Value,
    ) -> Self {
        Self::new(
            tool,
            Category::WrongType,
            label,
            Expect::ToolError(invalid_input()),
            args,
        )
    }

    pub fn oversized(tool: &'static str, label: &'static str, args: fn(&Fixture) -> Value) -> Self {
        Self::new(
            tool,
            Category::Oversized,
            label,
            Expect::ToolError(invalid_input()),
            args,
        )
    }

    pub fn envelope(tool: &'static str, label: &'static str, args: fn(&Fixture) -> Value) -> Self {
        Self::new(
            tool,
            Category::Envelope,
            label,
            Expect::ToolError(invalid_input()),
            args,
        )
    }

    pub fn resilience(
        tool: &'static str,
        label: &'static str,
        args: fn(&Fixture) -> Value,
    ) -> Self {
        Self::new(tool, Category::Resilience, label, Expect::Handled, args)
    }

    #[must_use]
    pub fn expect(mut self, expect: Expect) -> Self {
        self.expect = expect;
        self
    }

    #[must_use]
    pub fn check(mut self, check: Check) -> Self {
        self.check = Some(check);
        self
    }
}

/// Run one case against a fresh fixture, then prove the server still answers.
pub fn run_case(case: &Case) -> Result<(), String> {
    let name = format!("[{} / {:?} / {}]", case.tool, case.category, case.label);
    let mut fx = Fixture::new();
    let args = (case.args)(&fx);
    let response = call_tool(&mut fx.server, case.tool, args);
    let outcome = classify(&response);
    let matches = match (case.expect, &outcome) {
        (Expect::Success, Outcome::Success)
        | (Expect::Handled, Outcome::Success | Outcome::ToolError(_))
        | (Expect::AnyToolError, Outcome::ToolError(_)) => true,
        (Expect::ToolError(want), Outcome::ToolError(got)) => want.as_str() == got,
        (Expect::RpcError(want), Outcome::RpcError(got)) => want == *got,
        _ => false,
    };
    if !matches {
        let shown: String = response.to_string().chars().take(300).collect();
        return Err(format!(
            "{name} expected {:?}, got {outcome:?}: {shown}",
            case.expect
        ));
    }
    if let (Some(check), Outcome::Success) = (case.check, &outcome) {
        check(&response["result"]["structuredContent"]).map_err(|e| format!("{name} {e}"))?;
    }
    let probe = send(&mut fx.server, 8, "tools/list", json!({}));
    if probe["result"]["tools"]
        .as_array()
        .is_none_or(Vec::is_empty)
    {
        return Err(format!(
            "{name} server stopped answering tools/list afterwards: {probe}"
        ));
    }
    Ok(())
}

pub fn failures_of<'a>(cases: impl IntoIterator<Item = &'a Case>) -> Vec<String> {
    cases
        .into_iter()
        .filter_map(|c| run_case(c).err())
        .collect()
}

// ---------------------------------------------------------------------------
// Ceremony flows shared by the ownership, policy and revocation suites
// ---------------------------------------------------------------------------

/// A 16-byte user handle filled with `byte`, base64url.
pub fn handle(byte: u8) -> String {
    base64url::encode(&[byte; 16])
}

pub fn structured(reply: &Value) -> Value {
    reply["result"]["structuredContent"].clone()
}

/// Assert that `reply` is a tool error with exactly `code`.
pub fn expect_code(reply: &Value, code: ErrorCode) {
    assert_eq!(
        classify(reply),
        Outcome::ToolError(code.as_str().into()),
        "{reply}"
    );
}

/// The `structuredContent.error.message` of a tool error reply.
pub fn error_message(reply: &Value) -> String {
    structured(reply)["error"]["message"]
        .as_str()
        .unwrap_or_else(|| panic!("not a tool error: {reply}"))
        .to_owned()
}

/// Assert that `reply` is a success and return its `structuredContent`.
pub fn expect_success(reply: &Value) -> Value {
    assert_eq!(classify(reply), Outcome::Success, "{reply}");
    structured(reply)
}

/// The `credential` argument a caller would send for `auth`.
pub fn caller_credential(auth: &SoftAuthenticator) -> Value {
    json!({ "id": auth.id(), "publicKey": base64url::encode(&auth.cose_public_key), "counter": 0 })
}

/// Start a registration for `user_id` (presenting `grant`, when any) and return the raw tool
/// reply of verifying `auth`'s response. When the START is refused, that refusal is returned
/// instead, so callers can assert success or failure of either step.
pub fn try_register_with(
    server: &mut McpServer,
    auth: &mut SoftAuthenticator,
    user_id: &str,
    grant: Option<&str>,
) -> Value {
    let mut args = json!({ "user": { "id": user_id, "name": "owner@example.com" } });
    if let Some(grant) = grant {
        args["enrollmentGrant"] = json!(grant);
    }
    let start_reply = call_tool(server, GEN_REG, args);
    if classify(&start_reply) != Outcome::Success {
        return start_reply;
    }
    let started = structured(&start_reply);
    let options: CreationOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let response = serde_json::to_value(auth.register(&options, &Overrides::default())).unwrap();
    call_tool(
        server,
        VERIFY_REG,
        json!({ "ceremonyId": started["ceremonyId"], "response": response }),
    )
}

/// [`try_register_with`] without a grant.
pub fn try_register(server: &mut McpServer, auth: &mut SoftAuthenticator, user_id: &str) -> Value {
    try_register_with(server, auth, user_id, None)
}

/// Register `auth` for `user_id` and require success (the credential is stored).
pub fn register(server: &mut McpServer, auth: &mut SoftAuthenticator, user_id: &str) {
    expect_success(&try_register(server, auth, user_id));
}

/// Start a sign-in (optionally restricted to `restrict_to`) and answer it with `auth`,
/// claiming `claimed_handle` in `response.userHandle` (`None` omits the claim). Returns
/// (ceremonyId, response JSON).
pub fn signed_in(
    server: &mut McpServer,
    auth: &mut SoftAuthenticator,
    restrict_to: Option<&str>,
    claimed_handle: Option<&str>,
) -> (String, Value) {
    let args = restrict_to.map_or_else(|| json!({}), |u| json!({ "userId": u }));
    let started = structured(&call_tool(server, GEN_AUTH, args));
    let options: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let overrides = Overrides {
        user_handle: Some(claimed_handle.map(str::to_owned)),
        ..Overrides::default()
    };
    let response = serde_json::to_value(auth.authenticate(&options, &overrides)).unwrap();
    (started["ceremonyId"].as_str().unwrap().to_owned(), response)
}

/// Sign in with a stored `auth` on a fresh `ceremonyId` and return the raw verify reply.
pub fn sign_in_reply(server: &mut McpServer, auth: &mut SoftAuthenticator, owner: &str) -> Value {
    let (ceremony, response) = signed_in(server, auth, None, Some(owner));
    call_tool(
        server,
        VERIFY_AUTH,
        json!({ "ceremonyId": ceremony, "response": response }),
    )
}

/// Sign in with a stored `auth` and return the `enrollmentGrant` the server issued.
pub fn sign_in_grant(server: &mut McpServer, auth: &mut SoftAuthenticator, owner: &str) -> String {
    let result = expect_success(&sign_in_reply(server, auth, owner));
    result["enrollmentGrant"]
        .as_str()
        .unwrap_or_else(|| panic!("sign-in issued no enrollmentGrant: {result}"))
        .to_owned()
}
