//! Bounded local diagnostics. This binary has no signing or publication command.

use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::str::FromStr;

use gpgsign_config::{
    ConfigError, ValidatedConfiguration, ValidatedEffectivePolicy, ValidatedResolutionContext,
    resolve_policy,
};
use gpgsign_contracts::{ContractError, ValidatedSigningPlan, canonicalize, digest, parse_strict};
use gpgsign_domain::DigestDomain;

const MAX_INPUT: u64 = 16 * 1024 * 1024;
const MAX_CONFIGURATION_INPUT: u64 = gpgsign_config::MAX_CONFIG_BYTES as u64;
const HELP: &str = "GPGsignSystem foundation tools\n\
Usage:\n\
  gpgsign canonicalize INPUT.json\n\
  gpgsign digest DOMAIN INPUT.json\n\
  gpgsign validate-plan INPUT.json\n\
  gpgsign validate-config INPUT.json\n\
  gpgsign normalize-config INPUT.json\n\
  gpgsign validate-policy INPUT.json\n\
  gpgsign resolve-policy CONFIG.json CONTEXT.json\n\
  gpgsign --help\n\
  gpgsign --version\n\n\
These commands validate local contract data. They do not authorize, sign,\n\
publish or cryptographically verify a Git commit. Configuration and policy\n\
input is strict JSON only, at most 1 MiB. Other inputs allow at most 16 MiB.\n\
Validation or resolution does not activate configuration or verify\n\
registrations, enrollment or keys. Resolution input limits apply per file.\n";

enum CliError {
    Usage,
    Input,
    InputLimit,
    Contract(&'static str),
    Output,
}

impl CliError {
    fn code(&self) -> (&'static str, u8) {
        match self {
            Self::Usage => ("INVALID_ARGUMENTS: use gpgsign --help", 2),
            Self::Input => ("INPUT_UNREADABLE: a readable regular file is required", 4),
            Self::InputLimit => ("INPUT_TOO_LARGE: command input limit exceeded", 4),
            Self::Contract(_) => ("CONTRACT_INVALID", 3),
            Self::Output => ("OUTPUT_FAILED: could not write the result", 4),
        }
    }
}

impl From<ContractError> for CliError {
    fn from(error: ContractError) -> Self {
        Self::Contract(error.code())
    }
}

impl From<ConfigError> for CliError {
    fn from(error: ConfigError) -> Self {
        Self::Contract(error.code())
    }
}

fn read_input(path: &Path, maximum: u64) -> Result<Vec<u8>, CliError> {
    let before_open = path.metadata().map_err(|_| CliError::Input)?;
    if !before_open.is_file() {
        return Err(CliError::Input);
    }
    let file = File::open(path).map_err(|_| CliError::Input)?;
    let metadata = file.metadata().map_err(|_| CliError::Input)?;
    if !metadata.is_file() {
        return Err(CliError::Input);
    }
    if metadata.len() > maximum {
        return Err(CliError::InputLimit);
    }
    let mut bytes = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| CliError::Input)?;
    if bytes.len() as u64 > maximum {
        return Err(CliError::InputLimit);
    }
    Ok(bytes)
}

fn execute(args: &[OsString]) -> Result<Vec<u8>, CliError> {
    match args {
        [command] if command == "--help" || command == "-h" => Ok(HELP.as_bytes().to_vec()),
        [command] if command == "--version" => {
            Ok(format!("gpgsign {}\n", env!("CARGO_PKG_VERSION")).into_bytes())
        }
        [command, path] if command == "canonicalize" => {
            let value = parse_strict(&read_input(Path::new(path), MAX_INPUT)?)?;
            canonicalize(&value).map_err(CliError::from)
        }
        [command, domain, path] if command == "digest" => {
            let domain = domain.to_str().ok_or(CliError::Usage)?;
            let domain = DigestDomain::from_str(domain).map_err(|_| CliError::Usage)?;
            let value = parse_strict(&read_input(Path::new(path), MAX_INPUT)?)?;
            let result = digest(&value, domain).map_err(CliError::from)?;
            Ok(format!("{result}\n").into_bytes())
        }
        [command, path] if command == "validate-plan" => {
            let plan = ValidatedSigningPlan::from_json(&read_input(Path::new(path), MAX_INPUT)?)?;
            let summary = serde_json::json!({
                "status": "valid_contract",
                "signing_plan_digest": plan.digest(),
                "authorized": false,
                "git_objects_verified": false,
                "signature_verified": false,
            });
            let mut output = serde_json::to_vec(&summary).map_err(|_| CliError::Output)?;
            output.push(b'\n');
            Ok(output)
        }
        [command, path] if command == "validate-config" || command == "normalize-config" => {
            let configuration = ValidatedConfiguration::from_json(&read_input(
                Path::new(path),
                MAX_CONFIGURATION_INPUT,
            )?)?;
            if command == "normalize-config" {
                return Ok(configuration.canonical_bytes().to_vec());
            }
            let summary = serde_json::json!({
                "status": "valid_contract",
                "configuration_digest": configuration.digest(),
                "activated": false,
                "authorized": false,
                "endpoint_identity_verified": false,
                "signing_key_verified": false,
            });
            let mut output = serde_json::to_vec(&summary).map_err(|_| CliError::Output)?;
            output.push(b'\n');
            Ok(output)
        }
        [command, path] if command == "validate-policy" => {
            let policy = ValidatedEffectivePolicy::from_json(&read_input(
                Path::new(path),
                MAX_CONFIGURATION_INPUT,
            )?)?;
            let summary = serde_json::json!({
                "status": "valid_contract",
                "effective_policy_digest": policy.digest(),
                "authorized": false,
                "enrollment_verified": false,
                "automatic_scope_verified": false,
            });
            let mut output = serde_json::to_vec(&summary).map_err(|_| CliError::Output)?;
            output.push(b'\n');
            Ok(output)
        }
        [command, configuration_path, context_path] if command == "resolve-policy" => {
            let configuration = ValidatedConfiguration::from_json(&read_input(
                Path::new(configuration_path),
                MAX_CONFIGURATION_INPUT,
            )?)?;
            let context = ValidatedResolutionContext::from_json(&read_input(
                Path::new(context_path),
                MAX_CONFIGURATION_INPUT,
            )?)?;
            let resolution = resolve_policy(&configuration, &context)?;
            let summary = serde_json::json!({
                "status": "resolved_contract",
                "configuration_digest": resolution.configuration_digest(),
                "effective_policy_digest": resolution.policy().digest(),
                "effective_policy": resolution.policy().document(),
                "resolution_context": resolution.context().document(),
                "activated": false,
                "authorized": false,
                "registry_verified": false,
            });
            let mut output = serde_json::to_vec(&summary).map_err(|_| CliError::Output)?;
            output.push(b'\n');
            Ok(output)
        }
        _ => Err(CliError::Usage),
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).take(5).collect();
    match execute(&args).and_then(|bytes| {
        io::stdout()
            .lock()
            .write_all(&bytes)
            .map_err(|_| CliError::Output)
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let (message, status) = error.code();
            // Error messages deliberately omit input paths, document values and argv.
            if let CliError::Contract(detail) = error {
                let _ = writeln!(io::stderr().lock(), "{message}: {detail}");
            } else {
                let _ = writeln!(io::stderr().lock(), "{message}");
            }
            ExitCode::from(status)
        }
    }
}
