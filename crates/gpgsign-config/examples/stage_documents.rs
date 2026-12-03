//! Embedded synthetic fixtures only; no user paths, registry, state or keys.
use gpgsign_config::{ValidatedConfiguration, ValidatedEffectivePolicy};

fn main() -> Result<(), gpgsign_config::ConfigError> {
    let configuration =
        ValidatedConfiguration::from_json(include_bytes!("../../../examples/config.valid.json"))?;
    let policy = ValidatedEffectivePolicy::from_json(include_bytes!(
        "../../../contracts/fixtures/effective-policy-v1.json"
    ))?;
    println!(
        "Synthetic normalized configuration: {}",
        configuration.digest()
    );
    println!("Synthetic effective-policy document: {}", policy.digest());
    println!("Document validation only; no enrollment, activation, signing or publication.");
    Ok(())
}
