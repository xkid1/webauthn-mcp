//! Schema-driven checks: walk every tool's published `inputSchema`, break a valid sample one
//! constraint at a time, and require the server to enforce what it advertises.
//!
//! Limits of this guard (read before trusting a green run):
//! - a violation counts as enforced when the server answers with ANY `INVALID_INPUT` (or
//!   `ENCODING_ERROR` for `pattern`); it does not prove the error names the right field;
//! - for arrays only the FIRST item is walked, so constraints on later items are not probed;
//! - it checks one direction only, schema -> server (the server rejects what the schema
//!   forbids). It does not detect inputs the server rejects although the schema allows them.
//!
//! `schema_violations_match_the_known_gap_list` is the permanent regression guard: it fails when
//! any advertised constraint stops being enforced (a NEW gap) and, while `KNOWN_GAPS` is
//! non-empty, when a listed gap gets fixed. `KNOWN_GAPS` is empty: every constraint is enforced.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use webauthn_mcp::utils::base64url;

use crate::harness::{
    ANDROID, ASSET_LINKS, DELETE, Fixture, GEN_AUTH, GEN_REG, GET_CONFIG, INSPECT, LIST, Outcome,
    VERIFY_AUTH, VERIFY_REG, call_tool, catalogue, classify, invalid_input, new_server,
};

/// `(tool, JSON pointer, violated constraint)` for every schema constraint the server is known
/// not to enforce. Empty: add a row only for a confirmed, accepted `src/` gap.
const KNOWN_GAPS: &[(&str, &str, &str)] = &[];

#[derive(Debug, Clone)]
enum Op {
    Replace(String, Value),
    Remove(String),
    AddKey(String, String, Value),
}

#[derive(Debug, Clone)]
struct Mutation {
    tool: String,
    sample: usize,
    path: String,
    constraint: &'static str,
    op: Op,
}

fn join(ptr: &str, key: &str) -> String {
    format!("{ptr}/{key}")
}

fn walk(schema: &Value, value: &Value, ptr: &str, out: &mut Vec<(String, &'static str, Op)>) {
    let mut push = |path: &str, constraint: &'static str, op: Op| {
        out.push((path.to_owned(), constraint, op));
    };
    if schema.get("enum").is_some() {
        push(
            ptr,
            "enum",
            Op::Replace(ptr.into(), json!("__not_in_enum__")),
        );
    }
    match schema["type"].as_str() {
        Some("string") => {
            push(ptr, "type", Op::Replace(ptr.into(), json!(5)));
            if let Some(max) = schema["maxLength"].as_u64() {
                let over = "a".repeat(usize::try_from(max).unwrap() + 1);
                push(ptr, "maxLength", Op::Replace(ptr.into(), json!(over)));
            }
            if schema["minLength"].as_u64().is_some() {
                push(ptr, "minLength", Op::Replace(ptr.into(), json!("")));
            }
            if schema["pattern"].is_string() {
                push(ptr, "pattern", Op::Replace(ptr.into(), json!("***")));
            }
        }
        Some("integer") => {
            push(ptr, "type", Op::Replace(ptr.into(), json!("x")));
            if let Some(min) = schema["minimum"].as_i64() {
                push(ptr, "minimum", Op::Replace(ptr.into(), json!(min - 1)));
            }
            if let Some(max) = schema["maximum"].as_i64() {
                push(ptr, "maximum", Op::Replace(ptr.into(), json!(max + 1)));
            }
        }
        Some("boolean") => push(ptr, "type", Op::Replace(ptr.into(), json!("x"))),
        Some("array") => {
            push(ptr, "type", Op::Replace(ptr.into(), json!({})));
            let items = value.as_array().cloned().unwrap_or_default();
            if let (Some(max), Some(first)) = (schema["maxItems"].as_u64(), items.first()) {
                let over = vec![first.clone(); usize::try_from(max).unwrap() + 1];
                push(ptr, "maxItems", Op::Replace(ptr.into(), Value::Array(over)));
            }
            if schema["minItems"].as_u64().is_some() {
                push(ptr, "minItems", Op::Replace(ptr.into(), json!([])));
            }
            if let (Some(item_schema), Some(first)) = (schema.get("items"), items.first()) {
                walk(item_schema, first, &join(ptr, "0"), out);
            }
        }
        Some("object") => walk_object(schema, value, ptr, out),
        _ => {}
    }
}

fn walk_object(
    schema: &Value,
    value: &Value,
    ptr: &str,
    out: &mut Vec<(String, &'static str, Op)>,
) {
    if !ptr.is_empty() {
        out.push((ptr.into(), "type", Op::Replace(ptr.into(), json!("x"))));
        out.push((ptr.into(), "type-array", Op::Replace(ptr.into(), json!([]))));
    }
    let present = value.as_object().cloned().unwrap_or_default();
    if schema["additionalProperties"] == json!(false) {
        out.push((
            ptr.into(),
            "additionalProperties",
            Op::AddKey(ptr.into(), "unexpected".into(), json!(1)),
        ));
    }
    for required in schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if present.contains_key(required) {
            out.push((
                join(ptr, required),
                "required",
                Op::Remove(join(ptr, required)),
            ));
        }
    }
    let properties = schema["properties"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    if schema["minProperties"].as_u64().is_some() {
        out.push((
            ptr.into(),
            "minProperties",
            Op::Replace(ptr.into(), json!({})),
        ));
    }
    if schema["maxProperties"].as_u64().is_some() {
        // Add a second, individually valid string property so only the count is wrong.
        let extra = properties
            .iter()
            .find(|(k, s)| !present.contains_key(*k) && s["type"] == "string")
            .map(|(k, _)| k.clone());
        if let Some(key) = extra {
            out.push((
                ptr.into(),
                "maxProperties",
                Op::AddKey(ptr.into(), key, json!("AQID")),
            ));
        }
    }
    for (key, sub) in &properties {
        if let Some(v) = present.get(key) {
            walk(sub, v, &join(ptr, key), out);
        }
    }
}

/// Valid, schema-conformant samples that exercise every optional field of a tool. Each sample
/// uses a different branch of mutually exclusive fields. Fails loudly for an unknown tool.
fn samples(tool: &str, fx: &Fixture) -> Vec<Value> {
    let fp = crate::harness::FINGERPRINT;
    let user_handle = fx.auth.user_handle.clone().unwrap();
    match tool {
        GEN_REG => vec![json!({
            "user": { "id": base64url::encode(&[9u8; 16]), "name": "carol", "displayName": "Carol" },
            "excludeCredentials": [{ "id": "AQIDBA", "transports": ["usb"] }],
            "authenticatorSelection": {
                "authenticatorAttachment": "platform", "residentKey": "required",
                "requireResidentKey": true, "userVerification": "required"
            },
            "attestation": "none",
            "hints": ["security-key"],
            "timeoutMs": 60_000,
            "extensions": { "credProps": true }
        })],
        VERIFY_REG => vec![
            json!({ "ceremonyId": fx.reg_ceremony, "response": fx.reg_response,
                    "requireUserVerification": true, "store": true }),
            json!({ "expectedChallenge": fx.reg_challenge, "response": fx.reg_response }),
        ],
        GEN_AUTH => vec![json!({
            "userId": "dXNlci0xMjM",
            "allowCredentials": [{ "id": "AQIDBA", "transports": ["usb"] }],
            "userVerification": "preferred",
            "hints": ["hybrid"],
            "timeoutMs": 60_000,
            "extensions": {}
        })],
        VERIFY_AUTH => vec![
            json!({
                "ceremonyId": fx.authn_ceremony, "response": fx.assertion,
                "credential": { "id": fx.credential["id"], "publicKey": fx.credential["publicKey"],
                                "counter": 0, "transports": ["usb"] },
                "expectedUserHandle": user_handle, "requireUserVerification": true
            }),
            json!({ "expectedChallenge": fx.authn_challenge, "response": fx.assertion,
                    "credential": fx.credential }),
        ],
        LIST => vec![json!({ "userId": "dXNlci0xMjM" })],
        DELETE => vec![json!({ "credentialId": fx.auth.id() })],
        INSPECT => vec![
            json!({ "registrationResponse": fx.reg_response }),
            json!({ "authenticationResponse": fx.assertion }),
            json!({ "attestationObject": fx.reg_response["response"]["attestationObject"] }),
            json!({ "authenticatorData": fx.assertion["response"]["authenticatorData"] }),
            json!({ "clientDataJSON": fx.reg_response["response"]["clientDataJSON"] }),
        ],
        ANDROID => vec![
            json!({ "fingerprint": fp }),
            json!({ "origin": crate::harness::android_origin_for_fingerprint() }),
        ],
        ASSET_LINKS => vec![json!({ "apps": [{
            "packageName": "com.example.app", "sha256CertFingerprints": [fp],
            "includeLoginCredentials": false
        }] })],
        GET_CONFIG => vec![json!({})],
        other => {
            panic!("tests/mcp_tools/schema.rs has no valid sample for new tool `{other}`; add one")
        }
    }
}

fn apply(root: &mut Value, op: &Op) {
    match op {
        Op::Replace(ptr, v) if ptr.is_empty() => *root = v.clone(),
        Op::Replace(ptr, v) => *root.pointer_mut(ptr).unwrap() = v.clone(),
        Op::Remove(ptr) => {
            let (parent, key) = ptr.rsplit_once('/').unwrap();
            root.pointer_mut(parent)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(key);
        }
        Op::AddKey(ptr, key, v) => {
            let target = if ptr.is_empty() {
                Some(&mut *root)
            } else {
                root.pointer_mut(ptr)
            };
            target
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(key.clone(), v.clone());
        }
    }
}

fn mutations() -> Vec<Mutation> {
    let fx = Fixture::new();
    let mut server = new_server();
    let mut all = Vec::new();
    for tool in catalogue(&mut server) {
        let name = tool["name"].as_str().unwrap().to_owned();
        for (sample, value) in samples(&name, &fx).iter().enumerate() {
            let mut ops = Vec::new();
            walk(&tool["inputSchema"], value, "", &mut ops);
            all.extend(ops.into_iter().map(|(path, constraint, op)| Mutation {
                tool: name.clone(),
                sample,
                path,
                constraint,
                op,
            }));
        }
    }
    all
}

/// Whether a violation was enforced; the string explains a non-enforcement.
fn scan_one(m: &Mutation) -> Result<(), String> {
    let mut fx = Fixture::new();
    let mut args = samples(&m.tool, &fx).swap_remove(m.sample);
    apply(&mut args, &m.op);
    let response = call_tool(&mut fx.server, &m.tool, args);
    let outcome = classify(&response);
    // A malformed encoding is reported as ENCODING_ERROR, a stable code of its own; accept it
    // for `pattern` (the pattern is the base64url alphabet) and nowhere else.
    let encoding = webauthn_mcp::ErrorCode::EncodingError.as_str();
    match &outcome {
        Outcome::ToolError(code) if code == invalid_input().as_str() => Ok(()),
        Outcome::ToolError(code) if m.constraint == "pattern" && code == encoding => Ok(()),
        other => Err(format!("{other:?}")),
    }
}

/// `(tool, path, constraint)` -> how the server reacted, for every unenforced violation.
fn scan() -> Vec<((String, String, String), String)> {
    mutations()
        .iter()
        .filter_map(|m| {
            scan_one(m).err().map(|why| {
                (
                    (m.tool.clone(), m.path.clone(), m.constraint.to_owned()),
                    why,
                )
            })
        })
        .collect()
}

#[test]
fn schema_samples_are_valid_so_every_violation_is_attributable_to_one_constraint() {
    let mut server = new_server();
    let mut failures = Vec::new();
    for tool in catalogue(&mut server) {
        let name = tool["name"].as_str().unwrap();
        let count = samples(name, &Fixture::new()).len();
        for index in 0..count {
            let mut fx = Fixture::new();
            let args = samples(name, &fx).swap_remove(index);
            let outcome = classify(&call_tool(&mut fx.server, name, args));
            if outcome != Outcome::Success {
                failures.push(format!("{name} sample {index}: {outcome:?}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "invalid schema samples:\n{}",
        failures.join("\n")
    );
}

#[test]
fn schema_walk_generates_mutations_for_every_constraint_kind() {
    let kinds: BTreeSet<&str> = mutations().iter().map(|m| m.constraint).collect();
    for expected in [
        "type",
        "type-array",
        "enum",
        "maxLength",
        "minLength",
        "maxItems",
        "minItems",
        "minimum",
        "maximum",
        "pattern",
        "additionalProperties",
        "required",
        "minProperties",
        "maxProperties",
    ] {
        assert!(
            kinds.contains(expected),
            "no mutation of kind `{expected}` was generated: {kinds:?}"
        );
    }
}

#[test]
fn schema_violations_match_the_known_gap_list() {
    let found: BTreeSet<(String, String, String)> = scan().into_iter().map(|(k, _)| k).collect();
    let known: BTreeSet<(String, String, String)> = KNOWN_GAPS
        .iter()
        .map(|(t, p, c)| ((*t).to_owned(), (*p).to_owned(), (*c).to_owned()))
        .collect();
    let new_gaps: Vec<_> = found.difference(&known).collect();
    let fixed: Vec<_> = known.difference(&found).collect();
    assert!(
        new_gaps.is_empty() && fixed.is_empty(),
        "unenforced schema constraints changed.\nNEW gaps (src regressed or schema grew): {new_gaps:#?}\nFIXED gaps (remove from KNOWN_GAPS): {fixed:#?}"
    );
}
