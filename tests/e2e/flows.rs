//! Ceremony helpers shared by the journeys: each one is a short sequence of MCP tool calls made
//! the way an MCP client (and the browser or app behind it) would make them.

use serde_json::{Value, json};
use webauthn_mcp::types::{CreationOptionsJson, RequestOptionsJson};

use crate::common::process::{Client, ToolReply};
use crate::common::{Alg, Overrides, SoftAuthenticator};

pub const REG: &str = "webauthn_generate_registration_options";
pub const VERIFY_REG: &str = "webauthn_verify_registration";
pub const AUTH: &str = "webauthn_generate_authentication_options";
pub const VERIFY_AUTH: &str = "webauthn_verify_authentication";
pub const LIST: &str = "webauthn_list_credentials";
pub const DELETE: &str = "webauthn_delete_credential";
pub const GET_CONFIG: &str = "webauthn_get_config";

pub fn handle(byte: u8) -> String {
    webauthn_mcp::utils::base64url::encode(&[byte; 16])
}

pub fn authenticator() -> SoftAuthenticator {
    SoftAuthenticator::new(Alg::Es256)
}

/// Start a registration (`user_id` `None` lets the server generate the handle).
pub fn start_registration(
    client: &mut Client,
    user_id: Option<&str>,
    name: &str,
    grant: Option<&str>,
) -> ToolReply {
    let mut user = json!({ "name": name });
    if let Some(id) = user_id {
        user["id"] = json!(id);
    }
    let mut args = json!({ "user": user });
    if let Some(grant) = grant {
        args["enrollmentGrant"] = json!(grant);
    }
    client.tool(REG, &args)
}

/// Register `auth` (start, create, verify). Returns the verify reply, or the refusal when the
/// start itself is refused.
pub fn register_with(
    client: &mut Client,
    auth: &mut SoftAuthenticator,
    user_id: Option<&str>,
    name: &str,
    grant: Option<&str>,
    overrides: &Overrides,
    extra: &Value,
) -> ToolReply {
    let started = start_registration(client, user_id, name, grant);
    if started.is_error() {
        return started;
    }
    let started = started.ok();
    let options: CreationOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let response = serde_json::to_value(auth.register(&options, overrides)).unwrap();
    let mut args = json!({ "ceremonyId": started["ceremonyId"], "response": response });
    for (key, value) in extra.as_object().into_iter().flatten() {
        args[key] = value.clone();
    }
    client.tool(VERIFY_REG, &args)
}

/// [`register_with`] with defaults.
pub fn register(
    client: &mut Client,
    auth: &mut SoftAuthenticator,
    user_id: Option<&str>,
    grant: Option<&str>,
) -> ToolReply {
    register_with(
        client,
        auth,
        user_id,
        "alice@example.com",
        grant,
        &Overrides::default(),
        &json!({}),
    )
}

/// Register `auth` as the first passkey of a new user and return the owner's user handle.
pub fn first_passkey(client: &mut Client, auth: &mut SoftAuthenticator) -> String {
    let done = register(client, auth, None, None).ok();
    assert_eq!(done["stored"], true, "{done}");
    done["userId"].as_str().unwrap().to_owned()
}

/// Sign in with `auth` (start, get, verify). `restrict_to` limits the ceremony to one user.
pub fn sign_in_with(
    client: &mut Client,
    auth: &mut SoftAuthenticator,
    restrict_to: Option<&str>,
    overrides: &Overrides,
    extra: &Value,
) -> ToolReply {
    let args = restrict_to.map_or_else(|| json!({}), |u| json!({ "userId": u }));
    let started = client.tool(AUTH, &args).ok();
    let options: RequestOptionsJson = serde_json::from_value(started["options"].clone()).unwrap();
    let response = serde_json::to_value(auth.authenticate(&options, overrides)).unwrap();
    let mut args = json!({ "ceremonyId": started["ceremonyId"], "response": response });
    for (key, value) in extra.as_object().into_iter().flatten() {
        args[key] = value.clone();
    }
    client.tool(VERIFY_AUTH, &args)
}

/// [`sign_in_with`] with defaults (user-verified, no restriction).
pub fn sign_in(client: &mut Client, auth: &mut SoftAuthenticator) -> ToolReply {
    sign_in_with(client, auth, None, &Overrides::default(), &json!({}))
}

/// Sign in and return the `enrollmentGrant` the server issued.
pub fn grant_from_sign_in(client: &mut Client, auth: &mut SoftAuthenticator) -> String {
    let result = sign_in(client, auth).ok();
    result["enrollmentGrant"]
        .as_str()
        .unwrap_or_else(|| panic!("the sign-in issued no enrollmentGrant: {result}"))
        .to_owned()
}

pub fn delete(client: &mut Client, auth: &SoftAuthenticator) -> ToolReply {
    client.tool(DELETE, &json!({ "credentialId": auth.id() }))
}

/// `webauthn_list_credentials` for `user_id` (or everyone).
pub fn list(client: &mut Client, user_id: Option<&str>) -> Value {
    let args = user_id.map_or_else(|| json!({}), |u| json!({ "userId": u }));
    client.tool(LIST, &args).ok()
}

pub fn config(client: &mut Client) -> Value {
    client.tool(GET_CONFIG, &json!({})).ok()
}
