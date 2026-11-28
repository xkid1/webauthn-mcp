//! Test support: a software authenticator and an X.509 certificate minter.
#![allow(
    dead_code,
    unused_macros,
    unused_imports,
    clippy::missing_panics_doc,
    clippy::panic,
    clippy::print_stdout,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::option_option
)]

pub mod der;
pub mod process;

use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
use serde_json::{Value, json};
use webauthn_mcp::apps::mcp::McpServer;
use webauthn_mcp::apps::server_side::{ResolvedConfig, resolve};
use webauthn_mcp::libs::cbor;
use webauthn_mcp::types::{
    AssertionResponseJson, AttestationResponseJson, AuthenticationResponseJson, CborValue as C,
    CreationOptionsJson, RegistrationOptionsInput, RegistrationResponseJson, RelyingPartyConfig,
    RequestOptionsJson, UserInput,
};
use webauthn_mcp::utils::{base64url, random_bytes, sha256};

/// `n` random bytes as lowercase hex (unique names for temp files).
pub fn random_hex(n: usize) -> String {
    webauthn_mcp::utils::to_hex(&random_bytes(n).unwrap())
}

pub const RP_ID: &str = "example.com";
pub const ORIGIN: &str = "https://example.com";

pub mod flags {
    pub const UP: u8 = 0x01;
    pub const UV: u8 = 0x04;
    pub const BE: u8 = 0x08;
    pub const BS: u8 = 0x10;
    pub const AT: u8 = 0x40;
}

/// Declares a private `static` clock value and a matching `fn() -> i64` for
/// `RelyingParty::with_clock` (fn pointers cannot capture). Every test that moves time must
/// declare its own pair, because tests run in parallel threads:
/// `common::fake_clock!(TIME, clock, START_MS);`
macro_rules! fake_clock {
    ($time:ident, $clock:ident, $start:expr) => {
        static $time: ::std::sync::atomic::AtomicI64 = ::std::sync::atomic::AtomicI64::new($start);
        fn $clock() -> i64 {
            $time.load(::std::sync::atomic::Ordering::SeqCst)
        }
    };
}
pub(crate) use fake_clock;

/// Minimal registration input for `alice@example.com` with a generated user handle.
pub fn user() -> RegistrationOptionsInput {
    RegistrationOptionsInput {
        user: UserInput {
            id: None,
            name: "alice@example.com".into(),
            display_name: Some("Alice".into()),
        },
        exclude_credentials: vec![],
        authenticator_selection: None,
        attestation: None,
        hints: None,
        timeout_ms: None,
        extensions: None,
        enrollment_grant: None,
    }
}

/// [`user`] for the existing account `user_id`, presenting `grant` (when any).
pub fn user_with(user_id: &str, grant: Option<&str>) -> RegistrationOptionsInput {
    let mut input = user();
    input.user.id = Some(user_id.to_owned());
    input.enrollment_grant = grant.map(str::to_owned);
    input
}

/// Modern MCP protocol version used by [`rpc_send`].
pub const MCP_MODERN_VERSION: &str = "2026-07-28";

/// Send one modern-era JSON-RPC request and return the parsed reply. Panics when the server
/// produces no reply, a non-JSON reply, a wrong `jsonrpc` member or a different `id`.
#[allow(
    clippy::panic,
    reason = "a missing or malformed reply is a test failure; the message names the method"
)]
pub fn rpc_send(server: &mut McpServer, id: u64, method: &str, mut params: Value) -> Value {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": MCP_MODERN_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
    let raw = server
        .handle_message(&msg.to_string())
        .unwrap_or_else(|| panic!("{method} produced no response"));
    let reply: Value =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{method} reply is not JSON: {e}"));
    assert_eq!(
        reply["jsonrpc"], "2.0",
        "{method}: wrong jsonrpc member in {reply}"
    );
    assert_eq!(
        reply["id"], id,
        "{method}: reply id does not echo the request id: {reply}"
    );
    reply
}

pub fn base_config() -> RelyingPartyConfig {
    RelyingPartyConfig {
        rp_id: Some(RP_ID.into()),
        rp_name: Some("Example".into()),
        origins: vec![ORIGIN.into()],
        ..RelyingPartyConfig::default()
    }
}

pub fn config() -> ResolvedConfig {
    resolve(base_config()).unwrap()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Es256,
    EdDsa,
    Rs256,
}

impl Alg {
    pub fn id(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
            Self::Rs256 => -257,
        }
    }
}

enum Key {
    Ec(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    #[default]
    None,
    PackedSelf,
    PackedX5c,
    FidoU2f,
}

#[derive(Default, Clone)]
pub struct Overrides {
    pub kind: Option<String>,
    pub challenge: Option<String>,
    pub origin: Option<String>,
    pub cross_origin: Option<bool>,
    pub top_origin: Option<String>,
    pub rp_id: Option<String>,
    pub flags: Option<u8>,
    pub sign_count: Option<u32>,
    pub format: Format,
    pub chain: Vec<der::TestCertificate>,
    pub aaguid: Option<[u8; 16]>,
    pub corrupt_signature: bool,
    pub user_handle: Option<Option<String>>,
    pub cred_props: Option<bool>,
}

pub struct SoftAuthenticator {
    pub alg: Alg,
    key: Key,
    pub cose_public_key: Vec<u8>,
    pub credential_id: Vec<u8>,
    pub sign_count: u32,
    pub user_handle: Option<String>,
    ec_point: Option<Vec<u8>>,
}

fn rng() -> SystemRandom {
    SystemRandom::new()
}

impl SoftAuthenticator {
    pub fn new(alg: Alg) -> Self {
        let rng = rng();
        let (key, cose, ec_point) = match alg {
            Alg::Es256 => {
                let pkcs8 =
                    EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                        .unwrap();
                let kp = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                    pkcs8.as_ref(),
                    &rng,
                )
                .unwrap();
                let point = kp.public_key().as_ref().to_vec();
                let cose = C::Map(vec![
                    (C::Integer(1), C::Integer(2)),
                    (C::Integer(3), C::Integer(-7)),
                    (C::Integer(-1), C::Integer(1)),
                    (C::Integer(-2), C::Bytes(point[1..33].to_vec())),
                    (C::Integer(-3), C::Bytes(point[33..65].to_vec())),
                ]);
                (Key::Ec(kp), cose, Some(point))
            }
            Alg::EdDsa => {
                let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
                let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
                let cose = C::Map(vec![
                    (C::Integer(1), C::Integer(1)),
                    (C::Integer(3), C::Integer(-8)),
                    (C::Integer(-1), C::Integer(6)),
                    (C::Integer(-2), C::Bytes(kp.public_key().as_ref().to_vec())),
                ]);
                (Key::Ed(kp), cose, None)
            }
            Alg::Rs256 => {
                let kp =
                    RsaKeyPair::from_der(include_bytes!("../fixtures/rsa2048.pkcs1.der")).unwrap();
                let parts = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(kp.public());
                let cose = C::Map(vec![
                    (C::Integer(1), C::Integer(3)),
                    (C::Integer(3), C::Integer(-257)),
                    (C::Integer(-1), C::Bytes(parts.n)),
                    (C::Integer(-2), C::Bytes(parts.e)),
                ]);
                (Key::Rsa(kp), cose, None)
            }
        };
        Self {
            alg,
            key,
            cose_public_key: cbor::encode(&cose),
            credential_id: random_bytes(32).unwrap(),
            sign_count: 0,
            user_handle: None,
            ec_point,
        }
    }

    pub fn id(&self) -> String {
        base64url::encode(&self.credential_id)
    }

    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        match &self.key {
            Key::Ec(kp) => kp.sign(&rng(), data).unwrap().as_ref().to_vec(),
            Key::Ed(kp) => kp.sign(data).as_ref().to_vec(),
            Key::Rsa(kp) => {
                let mut sig = vec![0; kp.public().modulus_len()];
                kp.sign(&signature::RSA_PKCS1_SHA256, &rng(), data, &mut sig)
                    .unwrap();
                sig
            }
        }
    }

    fn client_data(kind: &str, challenge: &str, o: &Overrides) -> Vec<u8> {
        let mut v = json!({
            "type": o.kind.clone().unwrap_or_else(|| kind.into()),
            "challenge": o.challenge.clone().unwrap_or_else(|| challenge.into()),
            "origin": o.origin.clone().unwrap_or_else(|| ORIGIN.into()),
            "crossOrigin": o.cross_origin.unwrap_or(false),
        });
        if let Some(top) = &o.top_origin {
            v["topOrigin"] = Value::String(top.clone());
        }
        v.to_string().into_bytes()
    }

    fn header(rp_id: &str, flags: u8, count: u32) -> Vec<u8> {
        [
            sha256(rp_id.as_bytes()).as_slice(),
            &[flags],
            &count.to_be_bytes(),
        ]
        .concat()
    }

    pub fn register(
        &mut self,
        options: &CreationOptionsJson,
        o: &Overrides,
    ) -> RegistrationResponseJson {
        self.user_handle = Some(options.user.id.clone());
        let client_data = Self::client_data("webauthn.create", &options.challenge, o);
        let f = o.flags.unwrap_or(flags::UP | flags::UV | flags::AT);
        let aaguid = o.aaguid.unwrap_or([0; 16]);
        let mut auth_data = Self::header(
            o.rp_id.as_deref().unwrap_or(RP_ID),
            f,
            o.sign_count.unwrap_or(0),
        );
        if f & flags::AT != 0 {
            auth_data.extend_from_slice(&aaguid);
            auth_data.extend_from_slice(
                &u16::try_from(self.credential_id.len())
                    .unwrap()
                    .to_be_bytes(),
            );
            auth_data.extend_from_slice(&self.credential_id);
            auth_data.extend_from_slice(&self.cose_public_key);
        }
        let cdh = sha256(&client_data);
        let signed = [auth_data.as_slice(), &cdh].concat();
        let corrupt = |mut s: Vec<u8>| {
            if o.corrupt_signature {
                let last = s.len() - 1;
                s[last] ^= 1;
            }
            s
        };
        let (fmt, att_stmt) = match o.format {
            Format::None => ("none", C::Map(vec![])),
            Format::PackedSelf => (
                "packed",
                C::Map(vec![
                    (C::Text("alg".into()), C::Integer(self.alg.id().into())),
                    (C::Text("sig".into()), C::Bytes(corrupt(self.sign(&signed)))),
                ]),
            ),
            Format::PackedX5c => (
                "packed",
                C::Map(vec![
                    (C::Text("alg".into()), C::Integer(-7)),
                    (
                        C::Text("sig".into()),
                        C::Bytes(corrupt(o.chain[0].sign(&signed))),
                    ),
                    (
                        C::Text("x5c".into()),
                        C::Array(o.chain.iter().map(|c| C::Bytes(c.der.clone())).collect()),
                    ),
                ]),
            ),
            Format::FidoU2f => {
                let data = [
                    &[0u8][..],
                    &auth_data[..32],
                    &cdh,
                    &self.credential_id,
                    self.ec_point.as_ref().unwrap(),
                ]
                .concat();
                (
                    "fido-u2f",
                    C::Map(vec![
                        (
                            C::Text("sig".into()),
                            C::Bytes(corrupt(o.chain[0].sign(&data))),
                        ),
                        (
                            C::Text("x5c".into()),
                            C::Array(vec![C::Bytes(o.chain[0].der.clone())]),
                        ),
                    ]),
                )
            }
        };
        let attestation_object = cbor::encode(&C::Map(vec![
            (C::Text("fmt".into()), C::Text(fmt.into())),
            (C::Text("attStmt".into()), att_stmt),
            (C::Text("authData".into()), C::Bytes(auth_data)),
        ]));
        RegistrationResponseJson {
            id: self.id(),
            raw_id: self.id(),
            kind: "public-key".into(),
            response: AttestationResponseJson {
                client_data_json: base64url::encode(&client_data),
                attestation_object: base64url::encode(&attestation_object),
                authenticator_data: None,
                transports: Some(vec!["internal".into(), "hybrid".into(), "bogus".into()]),
                public_key_algorithm: Some(self.alg.id()),
                public_key: None,
            },
            authenticator_attachment: Some("platform".into()),
            client_extension_results: o
                .cred_props
                .map_or_else(|| json!({}), |rk| json!({ "credProps": { "rk": rk } })),
        }
    }

    pub fn authenticate(
        &mut self,
        options: &RequestOptionsJson,
        o: &Overrides,
    ) -> AuthenticationResponseJson {
        self.sign_count = o.sign_count.unwrap_or(self.sign_count + 1);
        let client_data = Self::client_data("webauthn.get", &options.challenge, o);
        let auth_data = Self::header(
            o.rp_id.as_deref().unwrap_or(RP_ID),
            o.flags.unwrap_or(flags::UP | flags::UV),
            self.sign_count,
        );
        let mut sig = self.sign(&[auth_data.as_slice(), &sha256(&client_data)].concat());
        if o.corrupt_signature {
            let last = sig.len() - 1;
            sig[last] ^= 1;
        }
        AuthenticationResponseJson {
            id: self.id(),
            raw_id: self.id(),
            kind: "public-key".into(),
            response: AssertionResponseJson {
                client_data_json: base64url::encode(&client_data),
                authenticator_data: base64url::encode(&auth_data),
                signature: base64url::encode(&sig),
                user_handle: o
                    .user_handle
                    .clone()
                    .unwrap_or_else(|| self.user_handle.clone()),
            },
            authenticator_attachment: Some("platform".into()),
            client_extension_results: json!({}),
        }
    }
}
