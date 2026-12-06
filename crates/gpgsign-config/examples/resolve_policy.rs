//! Embedded synthetic snapshot claims only; no live registry, database or keys.
use gpgsign_config::{ValidatedConfiguration, ValidatedResolutionContext, resolve_policy};

fn main() -> Result<(), gpgsign_config::ConfigError> {
    let configuration = ValidatedConfiguration::from_json(include_bytes!(
        "../tests/fixtures/policy-resolution-config-v1.json"
    ))?;
    let context = ValidatedResolutionContext::from_json(include_bytes!(
        "../tests/fixtures/policy-resolution-context-v1.json"
    ))?;
    let resolved = resolve_policy(&configuration, &context)?;
    let policy = resolved.policy().document();
    println!(
        "Synthetic configuration: {}",
        resolved.configuration_digest()
    );
    println!("Synthetic resolved policy: {}", resolved.policy().digest());
    println!(
        "Derived mode/gates: {} / {} / {}",
        policy["mode"].as_str().expect("validated mode"),
        policy["signing_gate"]
            .as_str()
            .expect("validated signing gate"),
        policy["publication_gate"]
            .as_str()
            .expect("validated publication gate"),
    );
    println!("Snapshot claims only; no authentication, activation, signing or publication.");
    Ok(())
}
