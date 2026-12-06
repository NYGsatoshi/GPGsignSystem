//! Synthetic state only. This example never opens a user/live daemon database.
use gpgsign_domain::{OperationId, RowVersion, UtcSeconds};
use gpgsign_state::{ActorId, AuditCheckpoint, PauseRequest, StateStore};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().join("synthetic-state");
    let mut state = StateStore::create(&root)?;
    let actor = ActorId::new("synthetic-owner")?;
    let request = PauseRequest::new(
        OperationId::parse("00000000-0000-4000-8000-000000000001")?,
        RowVersion::new(0)?,
        "Synthetic durable pause demonstration",
    )?;
    let receipt = state.pause(&actor, &request, UtcSeconds::new(1_796_256_000)?)?;
    let replay = state.pause(&actor, &request, UtcSeconds::new(1_796_256_001)?)?;
    assert_eq!(receipt, replay);
    let checkpoint = state.verify_audit(Some(&AuditCheckpoint::genesis()))?;
    let runtime = state.runtime().clone();
    drop(state);

    // The independent checkpoint is held by this synthetic caller, never read
    // back from an attacker-replaceable row inside the database being checked.
    let reopened = StateStore::open(&root, Some(&checkpoint))?;
    assert!(reopened.control()?.paused());
    assert_eq!(
        reopened.receipt(&actor, request.operation_id())?,
        Some(receipt)
    );
    println!(
        "SQLite {}: paused revision {}, audit sequence {}, replay and reopen verified.",
        runtime.sqlite_version(),
        reopened.control()?.state_revision().as_u64(),
        checkpoint.sequence()
    );
    println!("Synthetic local storage only; no daemon, approval, signer or publication.");
    Ok(())
}
