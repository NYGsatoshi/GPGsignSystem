"""Generate synthetic configuration/policy vectors with the Phase 0 Python oracle.

No Rust implementation is executed, and no endpoint, credential or signing
provider is accessed. Focused Python regressions also protect the reference
validator's budget, selected-profile, identity and protected-ref semantics.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests" / "contracts"))
from canonical import ContractError, canonical_bytes, digest  # noqa: E402
from config_reference import (  # noqa: E402
    ConfigError, normalize, validate, validate_effective_policy,
)


def changed(document, path, replacement):
    result = deepcopy(document)
    current = result
    parts = path.strip("/").split("/")
    for part in parts[:-1]:
        current = current[int(part)] if isinstance(current, list) else current[part]
    key = int(parts[-1]) if isinstance(current, list) else parts[-1]
    current[key] = replacement
    return result


def configuration_cases(base):
    yield "published-example", deepcopy(base)

    value = deepcopy(base)
    value["global"] = {"mode": "ManualApproval"}
    for field in ["upstream", "publication", "overrides", "limits"]:
        value["repositories"][0].pop(field, None)
    value["repositories"][0]["policy"] = {}
    yield "sparse-defaults-preserve-inheritance", value

    value = deepcopy(base)
    value["global"].update(
        pollingInterval="1m", approvalExpiration="1d",
        retryInitialDelay="1m", retryMaximumDelay="10m",
        operationalLogRetention="30d",
    )
    value["signingProfiles"][0]["fingerprint"] = "aBcDeF1234" * 4
    value["signingProfiles"][0]["signingSubkeyFingerprint"] = "dEf0123456" * 4
    repository = value["repositories"][0]
    repository["source"]["url"] = "HTTPS://EXAMPLE.invalid:443/Agent/Project.git/"
    repository["destination"]["url"] = "ssh://Git@EXAMPLE.invalid:22/Owner/Project.git/"
    repository["upstream"]["url"] = "https://EXAMPLE.invalid:443/Upstream/Project.git/"
    repository["mappings"] = [{"source": "AgentFix/Δ/*", "destination": "fix/Δ/*"}]
    repository["overrides"] = [{
        "branch": "AgentSecurity/é/*", "policy": {"approvalExpiration": "2h"},
    }]
    yield "duration-url-fingerprint-ref-normalization", value

    value = deepcopy(base)
    repository = value["repositories"][0]
    repository["source"]["url"] = "C:\\Example\\Agent\\Project.git\\"
    repository["destination"]["url"] = "/Example/Developer/Project.git///"
    repository["upstream"]["url"] = "/Example/Upstream/Project.git"
    yield "preserve-local-locator-spelling", value

    value = deepcopy(base)
    identity = value["identityProfiles"][0]
    identity["committer"]["name"] = "Synthetic e\u0301 🦀"
    identity["allowedAuthors"].append({"name": "Second Synthetic", "email": "second@example.invalid"})
    identity["allowedAuthors"].reverse()
    additional = deepcopy(value["signingProfiles"][0])
    additional["id"] = "another-openpgp"
    additional["fingerprint"] = "abcdef0123" * 4
    value["signingProfiles"].insert(0, additional)
    yield "preserve-unicode-and-array-order", value

    value = deepcopy(base)
    value["repositories"][0]["enabled"] = True
    value["global"].update(mode="Automatic", mandatoryManualApproval=True)
    value["repositories"][0]["policy"]["mode"] = "Automatic"
    yield "requested-automatic-mode-is-data-with-manual-flag", value

    value = deepcopy(base)
    value["repositories"][0]["limits"] = {
        "commitsPerPlan": 32,
        "cacheBytesPerRepository": 8 * 1024**3,
        "cacheBytesTotal": 12 * 1024**3,
        "minimumFreeDiskBytes": 8 * 1024**3,
        "diffPageBytes": 1024,
    }
    yield "lower-repository-ceilings-and-higher-reserve", value

    value = deepcopy(base)
    value["repositories"][0]["mappings"] = [
        {"source": "AgentFix/exact", "destination": "fix/exact"},
        {"source": "AgentFeature/*", "destination": "feature/*"},
    ]
    yield "literal-and-prefix-routes", value

    value = deepcopy(base)
    second = deepcopy(value["repositories"][0])
    second.update(
        id="second",
        source={"url": "https://example.invalid/developer/project.git"},
        destination={"url": "https://example.invalid/reviewer/project.git"},
        mappings=[{"source": "fix/*", "destination": "reviewed/*"}],
    )
    value["repositories"].append(second)
    yield "acyclic-two-repository-chain", value

    value = deepcopy(base)
    value["signingProfiles"][0]["fingerprint"] = "a" * 64
    value["signingProfiles"][0]["signingSubkeyFingerprint"] = "b" * 64
    yield "disabled-future-fingerprint-spelling", value


def policy_cases(base, limits):
    for mode, signing, publication in [
        ("Automatic", "automatic", "automatic"),
        ("ManualApproval", "manual", "covered_by_signing_approval"),
        ("ManualPublication", "automatic", "manual"),
        ("FullyManual", "manual", "manual"),
        ("SignOnly", "manual", "disabled"),
        ("SignOnly", "automatic", "disabled"),
        ("MonitorOnly", "disabled", "disabled"),
        ("Disabled", "disabled", "disabled"),
    ]:
        value = deepcopy(base)
        value.update(
            mode=mode, signing_gate=signing, publication_gate=publication,
            enrolled=signing != "disabled",
            automatic_scope_authorized="automatic" in (signing, publication),
        )
        yield f"{mode}-{signing}-{publication}", value
    value = deepcopy(base)
    value["scope_revision_ids"].reverse()
    yield "preserve-scope-revision-order", value
    for bound in ["minimum", "maximum"]:
        value = deepcopy(base)
        value["limits"] = {name: rule[bound] for name, rule in limits.items()}
        yield f"all-resource-{bound}-bounds", value


def rejected_configurations(base):
    for name, path, replacement in [
        ("unknown-global-property", "/global/typo", True),
        ("relaxed-tree-check", "/global/security", {"requireTreeEquality": False}),
        ("telemetry-unavailable", "/global/telemetry", True),
        ("startup-reconciliation-required", "/global/startupReconciliation", False),
        ("provider-unavailable", "/signingProfiles/0/provider", "ssh"),
        ("external-dco-unavailable", "/repositories/0/policy/dco", "ExternalPolicy"),
        ("rewrite-unavailable", "/repositories/0/policy/historyRewrite", "AllowControlledRewrite"),
        ("automatic-pr-unavailable", "/repositories/0/publication/autoCreatePullRequest", True),
        ("merge-unavailable", "/repositories/0/publication/autoMerge", True),
        ("unknown-profile", "/repositories/0/signingProfile", "missing-profile"),
        ("unknown-override-profile", "/repositories/0/overrides/0/identityProfile", "missing-profile"),
        ("polling-too-short", "/global/pollingInterval", "4s"),
        ("expiry-too-long", "/global/approvalExpiration", "8d"),
        ("retry-order", "/global/retryInitialDelay", "10m"),
        ("hard-plan-cap", "/global/limits/commitsPerPlan", 257),
        ("repository-raises-ceiling", "/repositories/0/limits", {"commitsPerPlan": 129}),
        ("repository-lowers-free-reserve", "/repositories/0/limits", {"minimumFreeDiskBytes": 1024**3}),
        ("capture-count-mismatch", "/repositories/0/mappings/0/destination", "literal"),
        ("protected-main-namespace", "/repositories/0/mappings/0/destination", "main/*"),
        ("nonterminal-wildcard", "/repositories/0/mappings/0/source", "Agent/*/topic"),
        ("credential-bearing-https", "/repositories/0/source/url", "https://synthetic-token@example.invalid/a.git"),
        ("percent-encoded-url", "/repositories/0/source/url", "https://example.invalid/a/%2e%2e/b.git"),
        ("external-helper", "/repositories/0/source/url", "ext::synthetic-helper"),
        ("ambiguous-override-mode", "/repositories/0/overrides/0/policy", {"mode": "Automatic"}),
        ("repository-own-cache-total", "/repositories/0/limits", {"cacheBytesTotal": 1024**3}),
        ("identity-name-final-newline", "/identityProfiles/0/committer/name", "Synthetic\n"),
        ("identity-email-final-newline", "/identityProfiles/0/committer/email", "synthetic@example.invalid\n"),
        ("alias-final-newline", "/signingProfiles/0/id", "example-openpgp\n"),
        ("fingerprint-final-newline", "/signingProfiles/0/fingerprint", "a" * 40 + "\n"),
        ("protected-main-casefold", "/repositories/0/mappings/0/destination", "MAIN/*"),
    ]:
        yield name, changed(base, path, replacement)
    for collection in ["signingProfiles", "identityProfiles", "repositories"]:
        value = deepcopy(base)
        value[collection].append(deepcopy(value[collection][0]))
        yield f"duplicate-{collection}", value
    for first, second in [("FIX/*", "fix/*"), ("Straße/*", "STRASSE/*"), ("Σ/*", "ς/*")]:
        value = deepcopy(base)
        value["repositories"][0]["mappings"] = [
            {"source": "AgentA/*", "destination": first},
            {"source": "AgentB/*", "destination": second},
        ]
        yield f"destination-casefold-{first}", value
    value = deepcopy(base)
    value["repositories"][0]["overrides"].append({"branch": "AgentSecurity/a*", "mode": "Automatic"})
    yield "overlapping-overrides", value
    value = deepcopy(base)
    second = deepcopy(value["repositories"][0])
    second.update(
        id="second", source=deepcopy(second["destination"]),
        destination=deepcopy(second["source"]),
        mappings=[{"source": "fix/*", "destination": "AgentFix/*"}],
    )
    value["repositories"].append(second)
    yield "two-repository-cycle", value
    for field in ["cacheBytesPerRepository", "fetchGrowthBytes"]:
        value = deepcopy(base)
        value["repositories"] = []
        value["global"]["limits"][field] = 100_000_000_000
        yield f"global-{field}-without-repositories", value
    for field in ["fingerprint", "signingSubkeyFingerprint"]:
        value = deepcopy(base)
        value["repositories"][0]["enabled"] = True
        value["signingProfiles"][0][field] = "a" * 64
        yield f"enabled-default-unsupported-{field}", value
        value = deepcopy(base)
        value["repositories"][0]["enabled"] = True
        other = deepcopy(value["signingProfiles"][0])
        other["id"] = "future-profile"
        other[field] = "b" * 64
        value["signingProfiles"].append(other)
        value["repositories"][0]["overrides"][0]["signingProfile"] = other["id"]
        yield f"enabled-override-unsupported-{field}", value
    value = deepcopy(base)
    repository = value["repositories"][0]
    repository["enabled"] = True
    repository["policy"]["requireKnownAuthor"] = False
    repository["overrides"][0]["policy"] = {"requireKnownAuthor": True}
    value["identityProfiles"][0]["allowedAuthors"] = []
    yield "override-tightens-empty-author-list", value
    value = deepcopy(base)
    value["repositories"][0]["enabled"] = True
    other = deepcopy(value["identityProfiles"][0])
    other.update(id="empty-author-profile", allowedAuthors=[])
    value["identityProfiles"].append(other)
    value["repositories"][0]["overrides"][0]["identityProfile"] = other["id"]
    yield "override-selects-empty-author-list", value
    for source, target in [("Straße", "STRASSE/*"), ("Σ", "ς/*")]:
        value = deepcopy(base)
        value["repositories"][0]["upstream"]["baseBranch"] = source
        value["repositories"][0]["mappings"][0]["destination"] = target
        yield f"protected-base-casefold-{source}", value


def vectors():
    base = json.loads((ROOT / "examples/config.valid.json").read_text(encoding="utf-8"))
    policy = json.loads((ROOT / "contracts/fixtures/effective-policy-v1.json").read_text(encoding="utf-8"))
    limits = json.loads((ROOT / "contracts/limits.v1.json").read_text(encoding="utf-8"))
    configurations = []
    policies = []
    rejections = []
    for name, value in configuration_cases(base):
        normalized = normalize(value)
        assert normalize(normalized) == normalized
        configurations.append({
            "name": name, "input": value,
            "canonical": canonical_bytes(normalized).decode("utf-8"),
            "digest": digest(normalized, "configuration"),
        })
    for name, value in policy_cases(policy, limits):
        validate_effective_policy(value)
        policies.append({
            "name": name, "input": value,
            "canonical": canonical_bytes(value).decode("utf-8"),
            "digest": digest(value, "effective-policy"),
        })
    for name, value in rejected_configurations(base):
        try:
            validate(value)
        except (ConfigError, ContractError):
            rejections.append({"name": name, "input": value})
        else:
            raise AssertionError(f"Python oracle accepted negative case: {name}")
    return {
        "oracle": "tests/contracts/config_reference.py and canonical.py; Python hashlib.sha256",
        "contract_version": 1,
        "configurations": configurations,
        "policies": policies,
        "rejected_configurations": rejections,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare committed bytes without rewriting")
    arguments = parser.parse_args()
    result = vectors()
    generated = (json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    destination = Path(__file__).with_name("configuration-policy-v1.json")
    counts = (len(result["configurations"]), len(result["policies"]), len(result["rejected_configurations"]))
    if arguments.check:
        if not destination.is_file() or destination.read_bytes() != generated:
            print("FAIL: configuration-policy-v1.json differs from the Python oracle", file=sys.stderr)
            sys.exit(1)
        print(f"PASS: {counts[0]} configuration, {counts[1]} policy and {counts[2]} rejection vectors")
    else:
        destination.write_bytes(generated)
        print(f"WROTE: {counts[0]} configuration, {counts[1]} policy and {counts[2]} rejection vectors")
