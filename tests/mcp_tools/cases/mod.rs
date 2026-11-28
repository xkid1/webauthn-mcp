//! Case tables, one file per category. Each constructor names the tool, the case and the
//! arguments; the expectation defaults to the documented convention (`INVALID_INPUT`).

mod missing;
mod oversized;
mod valid;
mod wrong_type;

use serde_json::{Value, json};

use crate::harness::{COVERED_TOOLS, Case};

/// Generic envelope cases applied to every tool: `arguments` that is not an object, and an
/// unknown top-level field.
fn envelope() -> Vec<Case> {
    let mut cases = Vec::new();
    for tool in COVERED_TOOLS {
        cases.push(
            Case::envelope(tool, "arguments is an array", |_| json!([])).expect(
                crate::harness::Expect::RpcError(crate::harness::INVALID_PARAMS),
            ),
        );
        cases.push(
            Case::envelope(tool, "arguments is a string", |_| json!("x")).expect(
                crate::harness::Expect::RpcError(crate::harness::INVALID_PARAMS),
            ),
        );
        cases.push(
            Case::envelope(tool, "arguments is a number", |_| json!(5)).expect(
                crate::harness::Expect::RpcError(crate::harness::INVALID_PARAMS),
            ),
        );
        // `arguments: null` is rejected by the call envelope (server.rs) before dispatch, so the
        // `args.is_null()` branch in tools.rs (webauthn_get_config) is unreachable via MCP.
        cases.push(
            Case::envelope(tool, "arguments is null", |_| Value::Null).expect(
                crate::harness::Expect::RpcError(crate::harness::INVALID_PARAMS),
            ),
        );
        cases.push(Case::envelope(
            tool,
            "unknown top-level field",
            |_| json!({ "definitelyNotAField": 1 }),
        ));
    }
    cases
}

pub fn all() -> Vec<Case> {
    let mut cases = valid::cases();
    cases.extend(missing::cases());
    cases.extend(wrong_type::cases());
    cases.extend(oversized::cases());
    cases.extend(oversized::resilience());
    cases.extend(envelope());
    cases
}
