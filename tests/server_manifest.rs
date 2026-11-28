//! `server.json` (the MCP registry manifest) must agree with the Dockerfile and Cargo.toml and
//! must tell a client how to run the image: required configuration and a persistent `/data`
//! volume. Reads files from the repository only; no process is started.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use serde_json::Value;

fn read(name: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(name)).unwrap()
}

fn manifest() -> Value {
    serde_json::from_str(&read("server.json")).unwrap()
}

fn oci_package(manifest: &Value) -> Value {
    manifest["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["registryType"] == "oci")
        .expect("server.json declares an OCI package")
        .clone()
}

fn all_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|v| all_strings(v, out)),
        Value::Object(map) => map.values().for_each(|v| all_strings(v, out)),
        _ => {}
    }
}

#[test]
fn manifest_name_matches_the_dockerfile_registry_label() {
    let dockerfile = read("Dockerfile");
    let label = dockerfile
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("LABEL io.modelcontextprotocol.server.name=")
        })
        .expect("the Dockerfile carries the registry ownership label");

    assert_eq!(
        label.trim_matches('"'),
        manifest()["name"].as_str().unwrap()
    );
}

#[test]
fn manifest_versions_equal_the_cargo_version() {
    let manifest = manifest();
    let package = oci_package(&manifest);

    let tag = package["identifier"]
        .as_str()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap();

    assert_eq!(tag, env!("CARGO_PKG_VERSION"), "OCI identifier tag");
    assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
    if let Some(version) = package.get("version") {
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
    }
}

#[test]
fn manifest_oci_identifier_points_at_the_ghcr_image_of_the_repository() {
    let manifest = manifest();

    let identifier = oci_package(&manifest)["identifier"]
        .as_str()
        .unwrap()
        .to_owned();

    assert!(
        identifier.starts_with("ghcr.io/xkid1/webauthn-mcp:"),
        "{identifier}"
    );
    assert_eq!(oci_package(&manifest)["transport"]["type"], "stdio");
}

#[test]
fn manifest_declares_the_three_required_environment_variables() {
    let manifest = manifest();
    let package = oci_package(&manifest);
    let variables = package["environmentVariables"]
        .as_array()
        .expect("environmentVariables is declared");

    for name in ["WEBAUTHN_RP_ID", "WEBAUTHN_RP_NAME", "WEBAUTHN_ORIGINS"] {
        let entry = variables
            .iter()
            .find(|v| v["name"] == name)
            .unwrap_or_else(|| panic!("{name} is not declared"));
        assert_eq!(entry["isRequired"], true, "{name} must be required");
        assert!(
            !entry["description"].as_str().unwrap_or_default().is_empty(),
            "{name} needs a description"
        );
    }
}

#[test]
fn manifest_never_ships_a_secret_or_a_default_for_the_required_variables() {
    let manifest = manifest();
    let package = oci_package(&manifest);

    for variable in package["environmentVariables"].as_array().unwrap() {
        assert_ne!(variable["isSecret"], true, "{variable}");
        if variable["isRequired"] == true {
            assert!(variable.get("default").is_none(), "{variable}");
        }
    }
}

#[test]
fn manifest_mounts_a_volume_at_data_so_credentials_survive_container_restarts() {
    let manifest = manifest();
    let package = oci_package(&manifest);
    let mut strings = Vec::new();
    all_strings(&package["runtimeArguments"], &mut strings);

    assert!(
        strings.iter().any(|s| s.contains("/data")),
        "runtimeArguments has no /data mount: {strings:?}"
    );
    assert!(
        strings
            .iter()
            .any(|s| s.contains("volume") || s == "-v" || s == "--volume"),
        "the /data mount must be a volume: {strings:?}"
    );
}

#[test]
fn dockerfile_data_directory_matches_the_manifest_mount() {
    let dockerfile = read("Dockerfile");

    assert!(
        dockerfile.contains("WEBAUTHN_CREDENTIALS_FILE=/data/"),
        "{dockerfile}"
    );
    assert!(dockerfile.contains("VOLUME [\"/data\"]"));
}
