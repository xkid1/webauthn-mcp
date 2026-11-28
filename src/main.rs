//! `webauthn-mcp` – WebAuthn relying party over MCP (stdio).

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use webauthn_mcp::apps::mcp::{McpServer, protocol, serve};
use webauthn_mcp::apps::server_side::{RelyingParty, load_config, resolve};

const HELP: &str = "webauthn-mcp – WebAuthn / passkeys relying party as an MCP stdio server

USAGE:
    webauthn-mcp [--config <file.json>] [--check-config]

OPTIONS:
    -c, --config <FILE>   JSON configuration file (see examples/config.example.json)
        --check-config    Validate configuration, print the resolved summary and exit
    -h, --help            Show this help (stdout)
    -V, --version         Show version (stdout)

ENVIRONMENT (overrides the file):
    WEBAUTHN_RP_ID, WEBAUTHN_RP_NAME, WEBAUTHN_ORIGINS (comma-separated),
    WEBAUTHN_TIMEOUT_MS, WEBAUTHN_USER_VERIFICATION, WEBAUTHN_REQUIRE_USER_VERIFICATION,
    WEBAUTHN_ATTESTATION, WEBAUTHN_ALGORITHMS, WEBAUTHN_COUNTER_POLICY,
    WEBAUTHN_TRUST_ANCHORS (comma-separated paths), WEBAUTHN_REQUIRE_TRUSTED_ATTESTATION,
    WEBAUTHN_CREDENTIALS_FILE,
    WEBAUTHN_ALLOW_CALLER_CREDENTIALS (1|true|yes or 0|false|no; default false: only
    credentials in the server store can sign in),
    WEBAUTHN_EXISTING_USER_ENROLLMENT (grant|deny; default grant: adding a passkey to a
    user who already has one needs the enrollmentGrant from a fresh sign-in; deny refuses it),
    WEBAUTHN_ALLOW_EXPLICIT_CHALLENGE (1|true|yes or 0|false|no; default false: verification
    needs a single-use ceremonyId, a caller-held expectedChallenge is refused)

OUTPUT:
    When serving, stdout carries only the MCP JSON-RPC stream. Logs, security events,
    startup warnings and the --check-config summary go to stderr.
";

struct Args {
    config: Option<PathBuf>,
    check: bool,
}

/// What the command line asks for.
enum Command {
    Run(Args),
    Help,
    Version,
}

fn parse_args() -> Result<Command, String> {
    let mut args = Args {
        config: None,
        check: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                args.config = Some(it.next().ok_or("--config needs a path")?.into());
            }
            "--check-config" => args.check = true,
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            other => return Err(format!("Unknown argument: {other}\n\n{HELP}")),
        }
    }
    Ok(Command::Run(args))
}

/// `--help` / `--version` output. These never start the server, so stdout is not the
/// JSON-RPC stream here and the text can be piped (`webauthn-mcp --help | less`). Written
/// through `io::stdout()` rather than `print!` (denied crate-wide to protect the stream).
/// A closed pipe (`| head`) is not an error.
fn print_info(text: &str) -> ExitCode {
    match std::io::stdout().lock().write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[webauthn-mcp] could not write to stdout: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(Command::Run(a)) => a,
        Ok(Command::Help) => return print_info(HELP),
        Ok(Command::Version) => {
            return print_info(&format!(
                "{} {}\n",
                protocol::SERVER_NAME,
                protocol::SERVER_VERSION
            ));
        }
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let env = |k: &str| std::env::var(k).ok();
    let rp = load_config(args.config.as_deref(), &env)
        .and_then(resolve)
        .and_then(RelyingParty::new);
    let rp = match rp {
        Ok(rp) => rp,
        Err(e) => {
            eprintln!("[webauthn-mcp] configuration error: {e}");
            return ExitCode::from(78); // EX_CONFIG
        }
    };
    // Before the --check-config return, so a config check shows them too.
    for warning in rp.startup_warnings() {
        eprintln!("[webauthn-mcp] warning: {warning}");
    }
    if args.check {
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&rp.config().summary()).unwrap_or_default()
        );
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "[webauthn-mcp] {} ready for rpId \"{}\" ({} origin(s)); MCP {:?}",
        protocol::SERVER_VERSION,
        rp.config().rp_id,
        rp.config().origins.len(),
        protocol::all_versions()
    );
    let mut server = McpServer::new(rp);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    match serve(&mut server, &mut stdin.lock(), &mut stdout.lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[webauthn-mcp] I/O error: {e}");
            ExitCode::FAILURE
        }
    }
}
