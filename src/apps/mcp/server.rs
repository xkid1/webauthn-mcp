//! JSON-RPC dispatcher for one MCP stdio process (dual-era: modern 2026-07-28 + legacy handshake).

use std::panic::{AssertUnwindSafe, catch_unwind};

use serde_json::{Map, Value, json};

use super::protocol::{
    INSTRUCTIONS, LEGACY_VERSIONS, META_PROTOCOL_VERSION, META_SERVER_INFO, MODERN_VERSIONS,
    RpcError, all_versions, capabilities, code, failure, server_info, success,
};
use super::{resources, tools};
use crate::apps::server_side::RelyingParty;

/// Every method [`McpServer::route`] knows (in some era). Only these names are ever written to
/// the log; any other client-chosen `method` string is logged as `<unknown>`.
const KNOWN_METHODS: &[&str] = &[
    "server/discover",
    "initialize",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/templates/list",
    "resources/read",
];

/// `method` if it is one of [`KNOWN_METHODS`], else a placeholder: never log client text.
fn loggable_method(method: &str) -> &'static str {
    KNOWN_METHODS
        .iter()
        .copied()
        .find(|known| *known == method)
        .unwrap_or("<unknown>")
}

/// Cache hint for list/read results (spec `CacheableResult`). The catalogue is static per process.
const LIST_TTL_MS: u64 = 3_600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Era {
    Modern,
    Legacy,
}

#[derive(Debug)]
pub struct McpServer {
    rp: RelyingParty,
    /// Negotiated legacy version once a legacy client sent `initialize`.
    legacy_version: Option<&'static str>,
}

impl McpServer {
    pub fn new(rp: RelyingParty) -> Self {
        Self {
            rp,
            legacy_version: None,
        }
    }

    pub fn relying_party(&self) -> &RelyingParty {
        &self.rp
    }

    /// Handle one inbound message. Returns the serialised response, or `None` for notifications.
    pub fn handle_message(&mut self, raw: &str) -> Option<String> {
        let response = match serde_json::from_str::<Value>(raw) {
            Err(_) => Some(failure(
                &Value::Null,
                &RpcError::new(code::PARSE_ERROR, "Parse error"),
            )),
            Ok(Value::Array(_)) => Some(failure(
                &Value::Null,
                &RpcError::new(code::INVALID_REQUEST, "JSON-RPC batching is not supported"),
            )),
            Ok(Value::Object(msg)) => self.handle_object(&msg),
            Ok(_) => Some(failure(
                &Value::Null,
                &RpcError::new(code::INVALID_REQUEST, "Invalid request"),
            )),
        };
        response.map(|v| v.to_string())
    }

    fn handle_object(&mut self, msg: &Map<String, Value>) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).map(str::to_owned);

        // Responses from the client (we never send requests) and notifications are ignored.
        let Some(method) = method else {
            return id
                .filter(|_| !msg.contains_key("result") && !msg.contains_key("error"))
                .map(|id| failure(&id, &RpcError::new(code::INVALID_REQUEST, "Missing method")));
        };
        let id = id?; // notification: notifications/initialized, notifications/cancelled, …
        if !matches!(id, Value::String(_) | Value::Number(_)) {
            return Some(failure(
                &Value::Null,
                &RpcError::new(code::INVALID_REQUEST, "id must be a string or number"),
            ));
        }
        if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(failure(
                &id,
                &RpcError::new(code::INVALID_REQUEST, "jsonrpc must be \"2.0\""),
            ));
        }
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        let outcome = catch_unwind(AssertUnwindSafe(|| self.route(&method, &params)));
        Some(match outcome {
            Ok(Ok((era, result))) => success(&id, &decorate(era, &method, result)),
            Ok(Err(err)) => failure(&id, &err),
            Err(_) => {
                eprintln!(
                    "[webauthn-mcp] internal error while handling {}",
                    loggable_method(&method)
                );
                failure(&id, &RpcError::new(code::INTERNAL_ERROR, "Internal error"))
            }
        })
    }

    fn era_for(&self, method: &str, params: &Value) -> Result<Era, RpcError> {
        let requested = params
            .get("_meta")
            .and_then(|m| m.get(META_PROTOCOL_VERSION));
        match requested {
            Some(Value::String(v)) if MODERN_VERSIONS.contains(&v.as_str()) => Ok(Era::Modern),
            // A legacy version named per request is served statelessly with legacy result shapes.
            Some(Value::String(v)) if LEGACY_VERSIONS.contains(&v.as_str()) => Ok(Era::Legacy),
            Some(Value::String(v)) => Err(RpcError::unsupported_version(v)),
            Some(_) => Err(RpcError::new(code::INVALID_PARAMS, "protocolVersion must be a string")),
            None if self.legacy_version.is_some() || method == "initialize" => Ok(Era::Legacy),
            // server/discover is the era probe and must always answer.
            None if method == "server/discover" => Ok(Era::Modern),
            None => Err(RpcError::new(
                code::INVALID_PARAMS,
                format!("Missing _meta[\"{META_PROTOCOL_VERSION}\"]; send one of {:?} or call initialize first", all_versions()),
            )
            .with_data(json!({ "supported": all_versions() }))),
        }
    }

    fn route(&mut self, method: &str, params: &Value) -> Result<(Era, Value), RpcError> {
        let era = self.era_for(method, params)?;
        let result = match (method, era) {
            ("server/discover", _) => json!({
                "supportedVersions": all_versions(),
                "capabilities": capabilities(),
                "instructions": INSTRUCTIONS,
            }),
            ("initialize", Era::Legacy) => self.initialize(params),
            // Legacy only: the 2026-07-28 revision removed `ping` (spec changelog, "Remove
            // `ping`, `logging/setLevel` …", SEP-2575), so a modern-era ping is -32601 below.
            ("ping", Era::Legacy) => json!({}),
            ("tools/list", _) => json!({ "tools": tools::list() }),
            ("tools/call", _) => self.call_tool(params)?,
            ("resources/list", _) => json!({ "resources": resources::list() }),
            ("resources/templates/list", _) => json!({ "resourceTemplates": [] }),
            ("resources/read", _) => {
                let uri = params
                    .get("uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcError::new(code::INVALID_PARAMS, "uri is required"))?;
                resources::read(&self.rp, uri).ok_or_else(|| {
                    RpcError::new(code::INVALID_PARAMS, "Resource not found")
                        .with_data(json!({ "uri": uri }))
                })?
            }
            _ => {
                return Err(RpcError::new(
                    code::METHOD_NOT_FOUND,
                    format!("Method not found: {method}"),
                ));
            }
        };
        Ok((era, result))
    }

    fn initialize(&mut self, params: &Value) -> Value {
        let requested = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let version = LEGACY_VERSIONS
            .iter()
            .copied()
            .find(|v| *v == requested)
            .unwrap_or(LEGACY_VERSIONS.first().copied().unwrap_or("2025-11-25"));
        self.legacy_version = Some(version);
        json!({
            "protocolVersion": version,
            "capabilities": capabilities(),
            "serverInfo": server_info(),
            "instructions": INSTRUCTIONS,
        })
    }

    fn call_tool(&mut self, params: &Value) -> Result<Value, RpcError> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::new(code::INVALID_PARAMS, "name is required"))?;
        if !tools::exists(name) {
            return Err(RpcError::new(
                code::INVALID_PARAMS,
                format!("Unknown tool: {name}"),
            ));
        }
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if !args.is_object() {
            return Err(RpcError::new(
                code::INVALID_PARAMS,
                "arguments must be an object",
            ));
        }
        Ok(match tools::call(&mut self.rp, name, args) {
            tools::ToolOutcome::Ok(value) => json!({
                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&value).unwrap_or_default() }],
                "structuredContent": value,
                "isError": false
            }),
            tools::ToolOutcome::Err(err) => {
                let body =
                    json!({ "error": { "code": err.code.as_str(), "message": err.message } });
                json!({
                    "content": [{ "type": "text", "text": format!("{}: {}", err.code, err.message) }],
                    "structuredContent": body,
                    "isError": true
                })
            }
        })
    }
}

/// Add modern-era result fields (`resultType`, serverInfo, cache hints).
fn decorate(era: Era, method: &str, mut result: Value) -> Value {
    if era == Era::Legacy {
        return result;
    }
    if let Some(obj) = result.as_object_mut() {
        obj.insert("resultType".into(), json!("complete"));
        let meta = obj.entry("_meta").or_insert_with(|| json!({}));
        if let Some(meta) = meta.as_object_mut() {
            meta.insert(META_SERVER_INFO.into(), server_info());
        }
        let cache_scope = match method {
            "server/discover" | "tools/list" | "resources/list" | "resources/templates/list" => {
                Some("public")
            }
            "resources/read" => Some("private"),
            _ => None,
        };
        if let Some(scope) = cache_scope {
            let ttl = if method == "resources/read" {
                0
            } else {
                LIST_TTL_MS
            };
            obj.insert("ttlMs".into(), json!(ttl));
            obj.insert("cacheScope".into(), json!(scope));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_method_names_are_logged() {
        for method in KNOWN_METHODS {
            assert_eq!(loggable_method(method), *method);
        }
        for client_text in [
            "",
            "tools/call ",
            "TOOLS/LIST",
            "x\n[webauthn-mcp] forged",
            "ping2",
        ] {
            assert_eq!(loggable_method(client_text), "<unknown>");
        }
    }
}
