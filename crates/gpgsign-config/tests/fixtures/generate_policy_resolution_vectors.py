"""Generate offline policy-resolution vectors using only the Python reference."""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests/contracts"))
from canonical import ContractError, canonical_bytes, digest  # noqa: E402
from policy_resolution_reference import make_context, resolve, uuid  # noqa: E402


def base_configuration():
    value = json.loads((ROOT / "examples/config.valid.json").read_text(encoding="utf-8"))
    value["repositories"][0]["enabled"] = True
    return value


def changed(value, path, replacement):
    result = deepcopy(value)
    current = result
    parts = path.strip("/").split("/")
    for part in parts[:-1]:
        current = current[int(part)] if isinstance(current, list) else current[part]
    current[int(parts[-1]) if isinstance(current, list) else parts[-1]] = replacement
    return result


def accepted():
    base = base_configuration()
    yield "published-policy-equivalence", base, make_context(base)
    sparse = deepcopy(base)
    sparse["global"] = {"mode": "ManualApproval"}
    sparse["repositories"][0]["policy"] = {}
    sparse["repositories"][0].pop("overrides")
    yield "inherited-defaults-with-two-scopes", sparse, make_context(sparse, include_binding=False)
    for mode in ["Automatic", "ManualApproval", "ManualPublication", "FullyManual", "SignOnly", "MonitorOnly", "Disabled"]:
        for mandatory in [False, True]:
            value = deepcopy(base)
            value["global"]["mandatoryManualApproval"] = mandatory
            value["repositories"][0]["policy"].update(mode=mode, signOnlyApproval="Automatic")
            automatic = not mandatory and mode in {"Automatic", "ManualPublication", "SignOnly"}
            yield f"mode-{mode}-mandatory-{mandatory}", value, make_context(value, automatic_scope_authorized=automatic)
    value = deepcopy(base)
    value["repositories"][0]["policy"].update(mode="SignOnly", signOnlyApproval="Manual")
    yield "sign-only-manual", value, make_context(value)
    value = deepcopy(base)
    value["global"].update(mode="Disabled", approvalExpiration="2h")
    value["repositories"][0]["policy"] = {"mode": "ManualPublication", "approvalExpiration": "1h"}
    value["repositories"][0]["overrides"] = [{"branch": "AgentFix/*", "mode": "FullyManual", "policy": {"approvalExpiration": "30m"}}]
    context = make_context(value, binding={"mode": "Automatic", "policy": {"approvalExpiration": "10m"}}, automatic_scope_authorized=True)
    yield "global-repository-pattern-binding-precedence", value, context
    value = deepcopy(base)
    value["repositories"][0]["enabled"] = False
    yield "disabled-repository-overrides-automatic-binding", value, make_context(value, binding={"mode": "Automatic"}, binding_state="pending")
    value = deepcopy(base)
    value["repositories"][0]["policy"]["mode"] = "MonitorOnly"
    yield "pending-monitoring-claims", value, make_context(value, binding_state="pending")
    value = deepcopy(base)
    value["repositories"][0]["source"]["credentialRef"] = "source-read"
    value["repositories"][0]["destination"] = {"url": value["repositories"][0]["source"]["url"], "credentialRef": "destination-write"}
    yield "shared-resource-distinct-role-access-revisions", value, make_context(value)
    value = deepcopy(base)
    value["repositories"][0]["destination"] = deepcopy(value["repositories"][0]["source"])
    context = make_context(value)
    context["destination_endpoint"] = deepcopy(context["source_endpoint"])
    yield "shared-resource-identical-access-revision", value, context
    yield "unicode-and-nested-capture-preserved", base, make_context(base, source_ref="refs/heads/AgentFix/日本語/é/topic")
    value = deepcopy(base)
    value["signingProfiles"].append({"id": "alternate-signing", "provider": "openpgp", "fingerprint": "A" * 40})
    alternate = deepcopy(value["identityProfiles"][0])
    alternate.update(id="alternate-identity", committer={"name": "Synthetic Alternate", "email": "alternate@example.invalid"})
    value["identityProfiles"].append(alternate)
    value["repositories"][0]["overrides"] = [{"branch": "AgentFix/*", "signingProfile": "alternate-signing", "identityProfile": "alternate-identity"}]
    yield "pattern-selected-profile-snapshots", value, make_context(value)
    yield "binding-restores-repository-profiles", value, make_context(value, binding={"signingProfile": "example-openpgp", "identityProfile": "example-developer"})
    value = deepcopy(base)
    value["repositories"][0]["limits"] = {"commitsPerPlan": 32, "minimumFreeDiskBytes": 4 * 1024**3}
    yield "effective-repository-budgets", value, make_context(value)
    yield "binding-dco-selection-is-not-attestation", base, make_context(base, binding={"policy": {"dco": "AttestOnApproval", "approvalExpiration": "2h"}})


def rejected():
    base = base_configuration()
    context = make_context(base)
    for name, path, value, code in [
        ("stale-config-digest", "/configuration_digest", "sha256:" + "a" * 64, "CONFIGURATION_MISMATCH"),
        ("unknown-repository", "/repository_alias", "unknown", "REPOSITORY_UNKNOWN"),
        ("wrong-destination", "/destination_ref", "refs/heads/fix/other", "BINDING_ROUTE_MISMATCH"),
        ("unmapped-source", "/source_ref", "refs/heads/AgentOther/topic", "BINDING_ROUTE_MISMATCH"),
        ("suspended-binding", "/binding_state", "suspended", "BINDING_INACTIVE"),
        ("retired-binding", "/binding_state", "retired", "BINDING_INACTIVE"),
        ("pending-signing", "/binding_state", "pending", "ENROLLMENT_REQUIRED"),
        ("global-snapshot-edited", "/scopes/global/value/idleBackoff", False, "SNAPSHOT_MISMATCH"),
        ("repository-snapshot-edited", "/scopes/repository/value/enabled", False, "SNAPSHOT_MISMATCH"),
        ("endpoint-snapshot-edited", "/source_endpoint/value/url", "https://example.invalid/other/project.git", "SNAPSHOT_MISMATCH"),
        ("profile-fingerprint-edited", "/signing_profile/value/fingerprint", "A" * 40, "SNAPSHOT_MISMATCH"),
        ("identity-snapshot-edited", "/identity_profile/value/committer/name", "Synthetic Different", "SNAPSHOT_MISMATCH"),
        ("scope-revision-reused", "/scopes/binding/revision_id", uuid(17), "SCOPE_MISMATCH"),
        ("endpoint-revision-cross-kind-reused", "/identity_profile/revision_id", uuid(3), "REGISTRATION_CONFLICT"),
        ("policy-revision-cross-kind-reused", "/policy_revision_id", uuid(17), "REGISTRATION_CONFLICT"),
        ("unknown-binding-profile", "/scopes/binding/value", {"signingProfile": "missing"}, "PROFILE_UNKNOWN"),
        ("unexpected-pattern-scope", "/scopes/pattern", {"revision_id": uuid(20), "value": {"branch": "refs/heads/AgentOther/*"}}, "SCOPE_MISMATCH"),
        ("ambiguous-binding-mode", "/scopes/binding/value", {"mode": "Automatic", "policy": {"mode": "Automatic"}}, "OVERRIDE_AMBIGUOUS"),
        ("future-binding-capability", "/scopes/binding/value", {"policy": {"dco": "ExternalPolicy"}}, "CAPABILITY_UNSUPPORTED"),
    ]:
        yield name, base, changed(context, path, value), code
    value = deepcopy(base)
    value["repositories"][0]["policy"]["mode"] = "Automatic"
    yield "automatic-without-scope", value, make_context(value), "AUTOMATIC_SCOPE_REQUIRED"
    value = deepcopy(base)
    value["repositories"][0]["overrides"] = [{"branch": "AgentFix/*", "mode": "FullyManual"}]
    c = make_context(value)
    c["scopes"]["pattern"] = None
    yield "missing-matched-pattern-scope", value, c, "SCOPE_MISMATCH"
    value = deepcopy(base)
    value["repositories"][0]["destination"] = deepcopy(value["repositories"][0]["source"])
    c = make_context(value)
    c["destination_endpoint"]["endpoint_id"] = uuid(6)
    yield "lexical-resource-split-identity", value, c, "REGISTRATION_CONFLICT"
    c = make_context(value)
    c["destination_endpoint"]["repository_id"] = uuid(5)
    yield "shared-resource-owner-mismatch", value, c, "REGISTRATION_CONFLICT"
    value["repositories"][0]["destination"]["credentialRef"] = "write-access"
    c = make_context(value)
    c["destination_endpoint"]["revision_id"] = c["source_endpoint"]["revision_id"]
    yield "access-revision-reused-with-different-credential", value, c, "REGISTRATION_CONFLICT"
    value = deepcopy(base)
    value["repositories"][0]["mappings"] = [{"source": "Agent*", "destination": "fix/*"}]
    c = make_context(value, source_ref="refs/heads/Agenttopic")
    c["source_ref"] = "refs/heads/Agent.foo"
    yield "concrete-capture-produces-invalid-ref", value, c, "REF_PATTERN_INVALID"


def vectors():
    result = {"contract_version": 1, "oracle": "Independent Python derivation and hashlib.sha256; no Rust output", "accepted": [], "rejected": []}
    for name, configuration, context in accepted():
        policy = resolve(configuration, context)
        result["accepted"].append({"name": name, "configuration": deepcopy(configuration), "context": deepcopy(context),
                                   "canonical": canonical_bytes(policy).decode("utf-8"),
                                   "digest": digest(policy, "effective-policy")})
    for name, configuration, context, expected in rejected():
        try:
            resolve(configuration, context)
        except ContractError as error:
            if error.code != expected:
                raise AssertionError(f"{name}: expected {expected}, got {error.code}") from error
        else:
            raise AssertionError(f"oracle accepted rejected case: {name}")
        result["rejected"].append({"name": name, "configuration": deepcopy(configuration), "context": deepcopy(context), "code": expected})
    expected = (ROOT / "contracts/fixtures/effective-policy-v1.canonical.json").read_bytes()
    if result["accepted"][0]["canonical"].encode("utf-8") != expected:
        raise AssertionError("independently resolved baseline changed the published policy fixture")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify exact committed bytes without rewriting")
    arguments = parser.parse_args()
    result = vectors()
    base = result["accepted"][0]
    files = {"policy-resolution-v1.json": result,
             "policy-resolution-config-v1.json": base["configuration"],
             "policy-resolution-context-v1.json": base["context"]}
    for name, value in files.items():
        expected = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        path = Path(__file__).with_name(name)
        if arguments.check:
            if path.read_bytes() != expected:
                raise AssertionError(f"{name} differs from the independent oracle")
        else:
            path.write_bytes(expected)
    print(f'{"PASS" if arguments.check else "WROTE"}: {len(result["accepted"])} resolved policies, '
          f'{len(result["rejected"])} rejected contexts and 2 example inputs; published policy bytes preserved')


if __name__ == "__main__":
    main()
