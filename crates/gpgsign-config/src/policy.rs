use std::collections::BTreeSet;

use serde_json::Value;

use crate::{Result, limits, shape};

pub(crate) fn validate(value: &Value) -> Result<()> {
    let fields = [
        "contract_version",
        "revision_id",
        "binding_id",
        "source_endpoint_revision_id",
        "destination_endpoint_revision_id",
        "signing_profile_revision_id",
        "identity_profile_revision_id",
        "scope_revision_ids",
        "mode",
        "signing_gate",
        "publication_gate",
        "enrollment",
        "enrolled",
        "automatic_scope_authorized",
        "dco_mode",
        "history_rewrite",
        "require_known_author",
        "approval_expiration_seconds",
        "author_policy",
        "merge_commits",
        "pending_manual_hold",
        "ci",
        "host_verification",
        "hard_denials",
        "limits",
    ];
    shape::object(value, &fields, &fields)?;
    shape::integer(&value["contract_version"], 1, 1)?;
    for name in [
        "revision_id",
        "binding_id",
        "source_endpoint_revision_id",
        "destination_endpoint_revision_id",
        "signing_profile_revision_id",
        "identity_profile_revision_id",
    ] {
        shape::uuid(&value[name])?;
    }
    let mut scopes = BTreeSet::new();
    for scope in shape::array(&value["scope_revision_ids"], 1, 4)? {
        shape::require(scopes.insert(shape::uuid(scope)?), "SCHEMA_INVALID")?;
    }
    let mode = shape::choice(&value["mode"], shape::MODES)?;
    let signing = shape::choice(&value["signing_gate"], &["manual", "automatic", "disabled"])?;
    let publication = shape::choice(
        &value["publication_gate"],
        &[
            "covered_by_signing_approval",
            "manual",
            "automatic",
            "disabled",
        ],
    )?;
    shape::choice(&value["enrollment"], shape::ENROLLMENTS)?;
    let enrolled = shape::boolean(&value["enrolled"])?;
    let automatic = shape::boolean(&value["automatic_scope_authorized"])?;
    shape::choice(
        &value["dco_mode"],
        &[
            "Disabled",
            "Preserve",
            "RequireExisting",
            "AttestOnApproval",
        ],
    )?;
    shape::choice(&value["history_rewrite"], &["Reject", "RequireApproval"])?;
    shape::boolean(&value["require_known_author"])?;
    shape::integer(&value["approval_expiration_seconds"], 60, 604800)?;
    shape::choice(&value["author_policy"], &["preserve"])?;
    shape::choice(&value["merge_commits"], &["Block"])?;
    shape::require(
        shape::boolean(&value["pending_manual_hold"])?,
        "SCHEMA_INVALID",
    )?;
    let ci = shape::object(&value["ci"], &["kind"], &["kind"])?;
    shape::choice(&ci["kind"], &["disabled"])?;
    shape::choice(&value["host_verification"], &["report_only"])?;
    let denials = [
        "repository_code_execution",
        "unconditional_force",
        "unregistered_signing",
        "unsigned_publication",
        "tree_mutation",
        "auto_merge",
    ];
    let hard_denials = shape::object(&value["hard_denials"], &denials, &denials)?;
    for denial in hard_denials.values() {
        shape::require(shape::boolean(denial)?, "SCHEMA_INVALID")?;
    }
    limits::validate(&value["limits"], true)?;
    limits::relationships(
        value["limits"]
            .as_object()
            .expect("validated complete limits"),
    )?;
    let consistent = match mode {
        "Automatic" => signing == "automatic" && publication == "automatic",
        "ManualApproval" => signing == "manual" && publication == "covered_by_signing_approval",
        "ManualPublication" => signing == "automatic" && publication == "manual",
        "FullyManual" => signing == "manual" && publication == "manual",
        "SignOnly" => matches!(signing, "manual" | "automatic") && publication == "disabled",
        "MonitorOnly" | "Disabled" => signing == "disabled" && publication == "disabled",
        _ => false,
    };
    shape::require(consistent, "POLICY_GATE_MISMATCH")?;
    shape::require(signing == "disabled" || enrolled, "ENROLLMENT_REQUIRED")?;
    shape::require(
        (signing != "automatic" && publication != "automatic") || automatic,
        "AUTOMATIC_SCOPE_REQUIRED",
    )
}
