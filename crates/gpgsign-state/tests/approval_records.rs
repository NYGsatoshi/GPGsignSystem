//! Approval/intent consistency against the frozen plan, policy and publication.
use gpgsign_config::ValidatedEffectivePolicy;
use gpgsign_contracts::{
    ValidatedOperationIntent, ValidatedPublicationDocument, ValidatedSigningPlan,
    ValidatedVerificationDocument, ValidatedVerifierProfile, canonicalize, parse_strict,
};
use gpgsign_domain::{ApprovalId, GitBytes, UtcSeconds, UuidId};
use gpgsign_state::{
    ActorId, ApprovalActorKind, ApprovalDecision, ApprovalGate, ApprovalProjection, ApprovalRecord,
    ApprovalRecordContext, ApprovalRevocation, ErrorCode, IntentTarget, PlanRevocation,
    PublicationTarget, RevocationSnapshot,
};
use serde_json::{Value, json};

const PLAN: &[u8] = include_bytes!("../../../contracts/fixtures/plan-v1.json");
const POLICY: &[u8] = include_bytes!("../../../contracts/fixtures/effective-policy-v1.json");
const PROFILE: &[u8] = include_bytes!("../../../contracts/fixtures/verifier-profile-v1.json");
const VERIFICATION: &[u8] = include_bytes!("../../../contracts/fixtures/verification-v1.json");
const PUBLICATION: &[u8] = include_bytes!("../../../contracts/fixtures/publication-v1.json");
const NOW: u64 = 1796256060;
const EXPIRES: u64 = 1796342400;

fn time(seconds: u64) -> UtcSeconds {
    UtcSeconds::new(seconds).unwrap()
}

fn id(number: u32) -> String {
    format!("00000000-0000-4000-8000-{number:012x}")
}

fn case(
    mode: &str,
    signing: &str,
    publication: &str,
    scope: &str,
    dco: &str,
) -> (ValidatedSigningPlan, ValidatedEffectivePolicy) {
    let mut policy = parse_strict(POLICY).unwrap();
    policy["mode"] = json!(mode);
    policy["signing_gate"] = json!(signing);
    policy["publication_gate"] = json!(publication);
    policy["automatic_scope_authorized"] =
        json!(signing == "automatic" || publication == "automatic");
    policy["dco_mode"] = json!(dco);
    let policy = ValidatedEffectivePolicy::from_json(&canonicalize(&policy).unwrap()).unwrap();
    let mut plan = parse_strict(PLAN).unwrap();
    plan["policy"]["mode"] = json!(mode);
    plan["policy"]["digest"] = json!(policy.digest());
    plan["authorization"]["scope"] = json!(scope);
    plan["dco"]["mode"] = json!(dco);
    if dco == "AttestOnApproval" {
        plan["dco"]["attestor_identity_b64"] =
            json!(GitBytes::from_bytes(b"Fixture Owner <owner@example.test>").unwrap());
    }
    let plan = ValidatedSigningPlan::from_value(plan).unwrap();
    (plan, policy)
}

fn manual() -> (ValidatedSigningPlan, ValidatedEffectivePolicy) {
    case(
        "ManualApproval",
        "manual",
        "covered_by_signing_approval",
        "sign_and_publish",
        "Preserve",
    )
}

fn publication(plan: &ValidatedSigningPlan) -> ValidatedPublicationDocument {
    let profile = ValidatedVerifierProfile::from_json(PROFILE).unwrap();
    let mut verification = parse_strict(VERIFICATION).unwrap();
    verification["signing_plan_digest"] = json!(plan.digest());
    let verification =
        ValidatedVerificationDocument::from_value(verification, plan, &profile).unwrap();
    let mut publication = parse_strict(PUBLICATION).unwrap();
    publication["signing_plan_digest"] = json!(plan.digest());
    publication["verification_digest"] = json!(verification.digest());
    ValidatedPublicationDocument::from_value(publication, plan, &verification).unwrap()
}

fn row(
    plan: &ValidatedSigningPlan,
    gate: ApprovalGate,
    actor: ApprovalActorKind,
    publication: Option<PublicationTarget<'_>>,
) -> ApprovalProjection {
    ApprovalProjection {
        id: ApprovalId::parse(&id(901)).unwrap(),
        signing_plan_id: plan.document().plan_id.clone(),
        publication_plan_id: publication.map(|p| p.id.clone()),
        gate,
        actor_kind: actor,
        actor_id: ActorId::new("synthetic-actor").unwrap(),
        decision: ApprovalDecision::Approved,
        subject_digest: publication.map_or_else(
            || plan.digest().as_content().clone(),
            |p| p.document.digest().as_content().clone(),
        ),
        created_at: time(NOW),
        expires_at: time(EXPIRES),
    }
}

fn evidence(row: &ApprovalProjection, plan: &ValidatedSigningPlan, attestation: Value) -> Value {
    json!({
        "contract_version": 1,
        "approval_id": row.id,
        "signing_plan_id": row.signing_plan_id,
        "publication_plan_id": row.publication_plan_id,
        "gate": row.gate.as_str(),
        "actor_kind": row.actor_kind.as_str(),
        "actor_id": row.actor_id.as_str(),
        "decision": row.decision.as_str(),
        "subject_digest": row.subject_digest,
        "created_at": row.created_at,
        "expires_at": row.expires_at,
        "policy_revision_id": plan.document().policy.revision_id,
        "policy_digest": plan.document().policy.digest,
        "reason": "synthetic review",
        "dco_attestation": attestation,
    })
}

fn record(
    row: ApprovalProjection,
    context: &ApprovalRecordContext<'_>,
) -> gpgsign_state::Result<ApprovalRecord> {
    let bytes = canonicalize(&evidence(&row, context.plan, Value::Null)).unwrap();
    ApprovalRecord::from_record(row, &bytes, context)
}

fn sign_intent(plan: &ValidatedSigningPlan, row: &ApprovalProjection) -> Value {
    let transform = plan
        .resolve_transform(0, &plan.document().destination_anchor_oid)
        .unwrap();
    json!({
        "contract_version": 1, "intent_id": id(902), "job_id": id(903),
        "signing_plan_digest": plan.digest(), "kind": "sign", "step_index": 0,
        "attempt": 1, "authorization_id": row.id, "publication_digest": null,
        "transform_digest": transform.digest(), "created_at": NOW,
    })
}

fn publish_intent(
    plan: &ValidatedSigningPlan,
    row: &ApprovalProjection,
    publication: &ValidatedPublicationDocument,
) -> ValidatedOperationIntent {
    ValidatedOperationIntent::from_value(json!({
        "contract_version": 1, "intent_id": id(904), "job_id": id(903),
        "signing_plan_digest": plan.digest(), "kind": "publish", "step_index": 0,
        "attempt": 1, "authorization_id": row.id,
        "publication_digest": publication.digest(),
        "transform_digest": null, "created_at": NOW,
    }))
    .unwrap()
}

#[test]
fn exact_canonical_evidence_and_projection_checks() {
    let (plan, policy) = manual();
    let context = ApprovalRecordContext {
        plan: &plan,
        policy: &policy,
        publication: None,
        actor_attestor: None,
    };
    let row = row(
        &plan,
        ApprovalGate::SignAndPublish,
        ApprovalActorKind::Human,
        None,
    );
    let evidence = evidence(&row, &plan, Value::Null);
    let bytes = canonicalize(&evidence).unwrap();
    let checked = ApprovalRecord::from_record(row.clone(), &bytes, &context).unwrap();
    assert_eq!(checked.projection(), &row);
    assert_eq!(checked.evidence_bytes(), bytes);
    assert!(!format!("{checked:?}").contains("synthetic"));
    for key in evidence.as_object().unwrap().keys() {
        let mut bad = evidence.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(
            ApprovalRecord::from_record(row.clone(), &canonicalize(&bad).unwrap(), &context)
                .is_err()
        );
    }
    for (key, value) in [
        ("actor_id", json!("other")),
        ("decision", json!("rejected")),
        ("gate", json!("sign")),
        ("reason", json!("x".repeat(513))),
        ("dco_attestation", json!({"accepted": true})),
        ("extra", json!(false)),
    ] {
        let mut bad = evidence.clone();
        bad[key] = value;
        assert!(
            ApprovalRecord::from_record(row.clone(), &canonicalize(&bad).unwrap(), &context)
                .is_err()
        );
    }
    let mut noncanonical = bytes.clone();
    noncanonical.push(b'\n');
    assert!(ApprovalRecord::from_record(row.clone(), &noncanonical, &context).is_err());
    let mut wrong = row.clone();
    wrong.expires_at = time(EXPIRES + 1);
    assert!(record(wrong, &context).is_err());
    let mut wrong = row.clone();
    wrong.signing_plan_id = gpgsign_domain::PlanId::parse(&id(99)).unwrap();
    assert!(record(wrong, &context).is_err());
    let (_, other_policy) = case("FullyManual", "manual", "manual", "sign", "Preserve");
    let wrong_context = ApprovalRecordContext {
        policy: &other_policy,
        ..context
    };
    assert!(record(row, &wrong_context).is_err());
}

#[test]
fn mode_gate_actor_and_publication_matrix() {
    use ApprovalActorKind::{Human, Policy};
    use ApprovalGate::{Publish, Sign, SignAndPublish};
    for (mode, signing, publication_gate, scope, expected_gate, expected_actor, expected_publish) in [
        (
            "ManualApproval",
            "manual",
            "covered_by_signing_approval",
            "sign_and_publish",
            SignAndPublish,
            Human,
            None,
        ),
        (
            "FullyManual",
            "manual",
            "manual",
            "sign",
            Sign,
            Human,
            Some(Human),
        ),
        (
            "ManualPublication",
            "automatic",
            "manual",
            "sign",
            Sign,
            Policy,
            Some(Human),
        ),
        (
            "Automatic",
            "automatic",
            "automatic",
            "sign_and_publish",
            SignAndPublish,
            Policy,
            Some(Policy),
        ),
        (
            "Automatic",
            "automatic",
            "automatic",
            "sign",
            Sign,
            Policy,
            Some(Policy),
        ),
        ("SignOnly", "manual", "disabled", "sign", Sign, Human, None),
        (
            "SignOnly",
            "automatic",
            "disabled",
            "sign",
            Sign,
            Policy,
            None,
        ),
    ] {
        let (plan, policy) = case(mode, signing, publication_gate, scope, "Preserve");
        let context = ApprovalRecordContext {
            plan: &plan,
            policy: &policy,
            publication: None,
            actor_attestor: None,
        };
        for gate in [Sign, SignAndPublish, Publish] {
            for actor in [Human, Policy] {
                assert_eq!(
                    record(row(&plan, gate, actor, None), &context).is_ok(),
                    gate == expected_gate && actor == expected_actor
                );
            }
        }
        if mode == "SignOnly" {
            continue;
        }
        let publication = publication(&plan);
        let local_id = UuidId::parse(&id(905)).unwrap();
        let target = PublicationTarget {
            id: &local_id,
            document: &publication,
        };
        let context = ApprovalRecordContext {
            publication: Some(target),
            ..context
        };
        for actor in [Human, Policy] {
            let row = row(&plan, Publish, actor, Some(target));
            assert_eq!(
                record(row, &context).is_ok(),
                expected_publish == Some(actor)
            );
        }
    }
}

#[test]
fn combined_and_separate_intent_linkage_expiry_rejection_and_revocation() {
    let (plan, policy) = manual();
    let context = ApprovalRecordContext {
        plan: &plan,
        policy: &policy,
        publication: None,
        actor_attestor: None,
    };
    let row = row(
        &plan,
        ApprovalGate::SignAndPublish,
        ApprovalActorKind::Human,
        None,
    );
    let checked = record(row.clone(), &context).unwrap();
    let intent = ValidatedOperationIntent::from_value(sign_intent(&plan, &row)).unwrap();
    let parent = &plan.document().destination_anchor_oid;
    let check = |revocations, now| {
        checked.check_intent_at(
            &intent,
            &plan,
            IntentTarget::Sign(parent),
            revocations,
            time(now),
        )
    };
    check(RevocationSnapshot::default(), NOW).unwrap();
    check(RevocationSnapshot::default(), EXPIRES - 1).unwrap();
    for now in [NOW - 1, EXPIRES, EXPIRES + 1] {
        assert_eq!(
            check(RevocationSnapshot::default(), now)
                .unwrap_err()
                .code(),
            ErrorCode::ApprovalInactive
        );
    }
    let mut changed = sign_intent(&plan, &row);
    changed["authorization_id"] = json!(id(999));
    let wrong = ValidatedOperationIntent::from_value(changed).unwrap();
    assert!(
        checked
            .check_intent_at(
                &wrong,
                &plan,
                IntentTarget::Sign(parent),
                RevocationSnapshot::default(),
                time(NOW)
            )
            .is_err()
    );

    let revoked = ApprovalRevocation {
        approval_id: row.id.clone(),
        actor_id: row.actor_id.clone(),
        reason_code: "USER_REVOKED".to_owned(),
        revoked_at: time(NOW + 1),
    };
    let snapshot = RevocationSnapshot {
        approval: Some(&revoked),
        plan: None,
    };
    checked.check_revocations(&plan, snapshot).unwrap();
    assert_eq!(
        check(snapshot, NOW).unwrap_err().code(),
        ErrorCode::ApprovalInactive
    );
    let wrong = ApprovalRevocation {
        revoked_at: time(NOW - 1),
        ..revoked.clone()
    };
    assert_eq!(
        checked
            .check_revocations(
                &plan,
                RevocationSnapshot {
                    approval: Some(&wrong),
                    plan: None
                }
            )
            .unwrap_err()
            .code(),
        ErrorCode::RevocationMismatch
    );
    let revoked_plan = PlanRevocation {
        signing_plan_id: row.signing_plan_id.clone(),
        actor_id: row.actor_id.clone(),
        reason_code: "POLICY_CHANGED".to_owned(),
        revoked_at: time(NOW),
    };
    assert_eq!(
        check(
            RevocationSnapshot {
                approval: None,
                plan: Some(&revoked_plan)
            },
            NOW
        )
        .unwrap_err()
        .code(),
        ErrorCode::ApprovalInactive
    );
    let wrong_plan = PlanRevocation {
        signing_plan_id: gpgsign_domain::PlanId::parse(&id(999)).unwrap(),
        ..revoked_plan.clone()
    };
    assert_eq!(
        checked
            .check_revocations(
                &plan,
                RevocationSnapshot {
                    approval: None,
                    plan: Some(&wrong_plan)
                }
            )
            .unwrap_err()
            .code(),
        ErrorCode::RevocationMismatch
    );

    let publication = publication(&plan);
    let local_id = UuidId::parse(&id(905)).unwrap();
    let target = PublicationTarget {
        id: &local_id,
        document: &publication,
    };
    let publish = publish_intent(&plan, &row, &publication);
    checked
        .check_intent_at(
            &publish,
            &plan,
            IntentTarget::Publish(target),
            RevocationSnapshot::default(),
            time(NOW),
        )
        .unwrap();
    let rejected = record(
        ApprovalProjection {
            decision: ApprovalDecision::Rejected,
            ..row
        },
        &context,
    )
    .unwrap();
    assert_eq!(
        rejected
            .check_intent_at(
                &intent,
                &plan,
                IntentTarget::Sign(parent),
                RevocationSnapshot::default(),
                time(NOW)
            )
            .unwrap_err()
            .code(),
        ErrorCode::ApprovalInactive
    );

    let (plan, policy) = case("FullyManual", "manual", "manual", "sign", "Preserve");
    let publication = publication_for(&plan);
    let target = PublicationTarget {
        id: &local_id,
        document: &publication,
    };
    let context = ApprovalRecordContext {
        plan: &plan,
        policy: &policy,
        publication: Some(target),
        actor_attestor: None,
    };
    let row = make_publication_row(&plan, target);
    let checked = record(row.clone(), &context).unwrap();
    let publish = publish_intent(&plan, &row, &publication);
    checked
        .check_intent_at(
            &publish,
            &plan,
            IntentTarget::Publish(target),
            RevocationSnapshot::default(),
            time(NOW),
        )
        .unwrap();
    let wrong_id = UuidId::parse(&id(906)).unwrap();
    let wrong_target = PublicationTarget {
        id: &wrong_id,
        document: &publication,
    };
    assert!(
        checked
            .check_intent_at(
                &publish,
                &plan,
                IntentTarget::Publish(wrong_target),
                RevocationSnapshot::default(),
                time(NOW)
            )
            .is_err()
    );
    let sign = ValidatedOperationIntent::from_value(sign_intent(&plan, &row)).unwrap();
    assert!(
        checked
            .check_intent_at(
                &sign,
                &plan,
                IntentTarget::Sign(&plan.document().destination_anchor_oid),
                RevocationSnapshot::default(),
                time(NOW)
            )
            .is_err()
    );
}

fn publication_for(plan: &ValidatedSigningPlan) -> ValidatedPublicationDocument {
    publication(plan)
}

fn make_publication_row(
    plan: &ValidatedSigningPlan,
    target: PublicationTarget<'_>,
) -> ApprovalProjection {
    row(
        plan,
        ApprovalGate::Publish,
        ApprovalActorKind::Human,
        Some(target),
    )
}

#[test]
fn dco_requires_distinct_human_identity_claim_and_exact_consent() {
    let (plan, policy) = case(
        "ManualApproval",
        "manual",
        "covered_by_signing_approval",
        "sign_and_publish",
        "AttestOnApproval",
    );
    let identity = plan.document().dco.attestor_identity_b64.as_ref().unwrap();
    let context = ApprovalRecordContext {
        plan: &plan,
        policy: &policy,
        publication: None,
        actor_attestor: Some(identity),
    };
    let row = row(
        &plan,
        ApprovalGate::SignAndPublish,
        ApprovalActorKind::Human,
        None,
    );
    assert!(record(row.clone(), &context).is_err());
    let consent = json!({"accepted": true, "identity_b64": identity, "plan_digest": plan.digest()});
    let bytes = canonicalize(&evidence(&row, &plan, consent.clone())).unwrap();
    ApprovalRecord::from_record(row.clone(), &bytes, &context).unwrap();
    let missing_identity = ApprovalRecordContext {
        actor_attestor: None,
        ..context
    };
    assert!(ApprovalRecord::from_record(row.clone(), &bytes, &missing_identity).is_err());
    for (key, value) in [
        ("accepted", json!(false)),
        (
            "identity_b64",
            json!(GitBytes::from_bytes(b"Other <other@example.test>").unwrap()),
        ),
        ("plan_digest", json!("sha256:".to_owned() + &"a".repeat(64))),
    ] {
        let mut changed = consent.clone();
        changed[key] = value;
        let bytes = canonicalize(&evidence(&row, &plan, changed)).unwrap();
        assert!(ApprovalRecord::from_record(row.clone(), &bytes, &context).is_err());
    }
    let rejected = ApprovalProjection {
        decision: ApprovalDecision::Rejected,
        ..row
    };
    assert!(record(rejected.clone(), &context).is_ok());
    assert!(ApprovalRecord::from_record(rejected, &bytes, &context).is_err());
    let (plan, policy) = case(
        "Automatic",
        "automatic",
        "automatic",
        "sign_and_publish",
        "AttestOnApproval",
    );
    let context = ApprovalRecordContext {
        plan: &plan,
        policy: &policy,
        publication: None,
        actor_attestor: plan.document().dco.attestor_identity_b64.as_ref(),
    };
    let row = make_automatic_row(&plan);
    assert!(record(row, &context).is_err());
}

fn make_automatic_row(plan: &ValidatedSigningPlan) -> ApprovalProjection {
    row(
        plan,
        ApprovalGate::SignAndPublish,
        ApprovalActorKind::Policy,
        None,
    )
}
