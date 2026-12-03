"""Independent deterministic policy-resolution oracle for synthetic snapshot claims.

This module never reads a registry, authenticates enrollment, resolves a real
endpoint, activates configuration or grants permission to sign or publish.
"""
from __future__ import annotations

from copy import deepcopy
import re

from canonical import ContractError, canonical_bytes, digest, parse_strict, schema_validate
from config_reference import (
    ConfigError, _check_shape, endpoint_identity, normalize, ref_pattern,
    seconds, validate, validate_effective_policy,
)

MAX_BYTES = 1_048_576
DEFAULT_POLICY = {
    "enrollment": "PatternDiscovery", "historyRewrite": "RequireApproval",
    "dco": "Preserve", "requireKnownAuthor": True, "signOnlyApproval": "Manual",
}
POLICY_FIELDS = {
    "mode", "enrollment", "historyRewrite", "destinationConflict", "mergeCommits",
    "dco", "signOnlyApproval", "requireKnownAuthor", "approvalExpiration",
}
GATES = {
    "Automatic": ("automatic", "automatic"),
    "ManualApproval": ("manual", "covered_by_signing_approval"),
    "ManualPublication": ("automatic", "manual"),
    "FullyManual": ("manual", "manual"),
    "MonitorOnly": ("disabled", "disabled"),
    "Disabled": ("disabled", "disabled"),
}


def fail(code):
    raise ContractError(code)


def uuid(number):
    """Stable synthetic fixture identifier, not a production UUID generator."""
    return f"00000000-0000-4000-8000-{number:012d}"


def _ref(value):
    if (not isinstance(value, str) or not value.startswith("refs/heads/")
            or len(value.encode("utf-8")) > 1024 or "*" in value):
        fail("REF_PATTERN_INVALID")
    try:
        if ref_pattern(value) != value:
            fail("REF_PATTERN_INVALID")
    except ConfigError:
        fail("REF_PATTERN_INVALID")


def _exact_fields(value):
    if isinstance(value, list):
        for item in value:
            _exact_fields(item)
    elif isinstance(value, dict):
        for name, item in value.items():
            if name.endswith("_id"):
                if (not isinstance(item, str)
                        or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", item)
                        or item == "00000000-0000-0000-0000-000000000000"):
                    fail("SCHEMA_INVALID")
            if name in {"id", "repository_alias", "signingProfile", "identityProfile", "credentialRef"}:
                if not isinstance(item, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", item):
                    fail("SCHEMA_INVALID")
            if name in {"fingerprint", "signingSubkeyFingerprint"}:
                if not isinstance(item, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", item):
                    fail("SCHEMA_INVALID")
            if name == "url":
                try:
                    endpoint_identity(item)
                except ConfigError:
                    fail("SCHEMA_INVALID")
            _exact_fields(item)
        if set(value) == {"name", "email"}:
            if (not re.fullmatch(r"[^<>\x00-\x1f\x7f]+", value["name"])
                    or not re.fullmatch(r"[^<> \x00-\x1f\x7f]+@[^<> \x00-\x1f\x7f]+", value["email"])):
                fail("SCHEMA_INVALID")


def validate_context(context):
    _check_shape(context)
    schema_validate(context, "policy-resolution-context.schema.json")
    _exact_fields(context)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", context["configuration_digest"]):
        fail("SCHEMA_INVALID")
    _ref(context["source_ref"])
    _ref(context["destination_ref"])
    # Reuse the independent configuration validator for standalone global and
    # profile claims; references from the full repository are resolved later.
    validate({
        "version": 1, "global": context["scopes"]["global"]["value"],
        "signingProfiles": [context["signing_profile"]["value"]],
        "identityProfiles": [context["identity_profile"]["value"]],
        "repositories": [],
    })
    for scope_name in ["pattern", "binding"]:
        scope = context["scopes"][scope_name]
        if scope is not None:
            override = scope["value"]
            policy = override.get("policy", {})
            if "mode" in override and "mode" in policy:
                fail("OVERRIDE_AMBIGUOUS")
            _policy_capabilities(policy)
    _policy_capabilities(context["scopes"]["repository"]["value"]["policy"])
    if len(canonical_bytes(context)) > MAX_BYTES:
        fail("DOCUMENT_SIZE")
    return context


def parse_context(data):
    if not isinstance(data, bytes) or len(data) > MAX_BYTES:
        fail("DOCUMENT_SIZE")
    return validate_context(parse_strict(data))


def _policy_capabilities(policy):
    if (policy.get("dco") == "ExternalPolicy"
            or policy.get("historyRewrite") in {"CreateNewBranch", "AllowControlledRewrite"}):
        fail("CAPABILITY_UNSUPPORTED")
    if "approvalExpiration" in policy and not 60 <= seconds(policy["approvalExpiration"]) <= 604800:
        fail("DURATION_RANGE")


def matches(pattern, source):
    pattern = ref_pattern(pattern)
    return (source.startswith(pattern[:-1]) and len(source) > len(pattern) - 1
            if pattern.endswith("*") else source == pattern)


def mapped_ref(repository, source):
    mappings = [item for item in repository["mappings"] if matches(item["source"], source)]
    if len(mappings) != 1:
        fail("BINDING_ROUTE_MISMATCH")
    selected = mappings[0]
    if selected["source"].endswith("*"):
        result = selected["destination"][:-1] + source[len(selected["source"]) - 1:]
    else:
        result = selected["destination"]
    _ref(result)
    return result


def selections(configuration, repository, pattern, binding):
    options = DEFAULT_POLICY | {
        "mode": configuration["global"]["mode"],
        "approvalExpiration": configuration["global"]["approvalExpiration"],
    } | repository["policy"]
    signing = repository["signingProfile"]
    identity = repository["identityProfile"]
    for override in [pattern, binding]:
        if override is None:
            continue
        options |= override.get("policy", {})
        if "mode" in override:
            options["mode"] = override["mode"]
        signing = override.get("signingProfile", signing)
        identity = override.get("identityProfile", identity)
    return options, signing, identity


def _profile(configuration, name, alias):
    values = [item for item in configuration[name] if item["id"] == alias]
    if len(values) != 1:
        fail("PROFILE_UNKNOWN")
    return values[0]


def _registration_consistency(context):
    source, destination = context["source_endpoint"], context["destination_endpoint"]
    a = endpoint_identity(source["value"]["url"])
    b = endpoint_identity(destination["value"]["url"])
    if source["revision_id"] == destination["revision_id"] and source != destination:
        fail("REGISTRATION_CONFLICT")
    if source["endpoint_id"] == destination["endpoint_id"]:
        if source["repository_id"] != destination["repository_id"] or a != b:
            fail("REGISTRATION_CONFLICT")
    elif a == b:
        fail("REGISTRATION_CONFLICT")


def _revision_consistency(context, scopes):
    claims = [(context[name]["revision_id"], kind, context[name]) for name, kind in [
        ("source_endpoint", "endpoint"), ("destination_endpoint", "endpoint"),
        ("signing_profile", "signing_profile"), ("identity_profile", "identity_profile"),
    ]]
    claims.append((context["policy_revision_id"], "effective_policy", context["policy_revision_id"]))
    claims.extend((scopes[name]["revision_id"], name, scopes[name])
                  for name in ["global", "repository", "pattern", "binding"] if scopes[name] is not None)
    for index, (identifier, kind, value) in enumerate(claims):
        for other_id, other_kind, other_value in claims[:index]:
            if identifier == other_id and (kind != other_kind or value != other_value):
                fail("REGISTRATION_CONFLICT")


def resolve(configuration, context):
    configuration = normalize(configuration)
    validate_context(context)
    if context["configuration_digest"] != digest(configuration, "configuration"):
        fail("CONFIGURATION_MISMATCH")
    repositories = [item for item in configuration["repositories"] if item["id"] == context["repository_alias"]]
    if len(repositories) != 1:
        fail("REPOSITORY_UNKNOWN")
    repository = repositories[0]
    if context["binding_state"] in {"suspended", "retired"}:
        fail("BINDING_INACTIVE")
    if mapped_ref(repository, context["source_ref"]) != context["destination_ref"]:
        fail("BINDING_ROUTE_MISMATCH")
    _registration_consistency(context)
    if (context["source_endpoint"]["endpoint_id"] == context["destination_endpoint"]["endpoint_id"]
            and context["source_ref"].casefold() == context["destination_ref"].casefold()):
        fail("BINDING_ROUTE_MISMATCH")
    for role in ["source", "destination"]:
        if context[role + "_endpoint"]["value"] != repository[role]:
            fail("SNAPSHOT_MISMATCH")
    scopes = context["scopes"]
    if (scopes["global"]["value"] != configuration["global"]
            or scopes["repository"]["value"] != repository):
        fail("SNAPSHOT_MISMATCH")
    patterns = [item for item in repository["overrides"] if matches(item["branch"], context["source_ref"])]
    if len(patterns) > 1:
        fail("SCOPE_MISMATCH")
    pattern = patterns[0] if patterns else None
    if (pattern is None) != (scopes["pattern"] is None):
        fail("SCOPE_MISMATCH")
    if pattern is not None and scopes["pattern"]["value"] != pattern:
        fail("SCOPE_MISMATCH")
    binding = scopes["binding"]["value"] if scopes["binding"] is not None else None
    options, signing_alias, identity_alias = selections(configuration, repository, pattern, binding)
    signing = _profile(configuration, "signingProfiles", signing_alias)
    identity = _profile(configuration, "identityProfiles", identity_alias)
    if (context["signing_profile"]["value"] != signing
            or context["identity_profile"]["value"] != identity):
        fail("SNAPSHOT_MISMATCH")
    scope_ids = [scopes[role]["revision_id"] for role in ["global", "repository", "pattern", "binding"]
                 if scopes[role] is not None]
    if len(scope_ids) != len(set(scope_ids)):
        fail("SCOPE_MISMATCH")
    _revision_consistency(context, scopes)
    if repository["enabled"]:
        if any(len(signing[name]) != 40 for name in ["fingerprint", "signingSubkeyFingerprint"] if name in signing):
            fail("FINGERPRINT_UNSUPPORTED")
        if options["requireKnownAuthor"] and not identity["allowedAuthors"]:
            fail("AUTHOR_ALLOWLIST_REQUIRED")
    mode = options["mode"] if repository["enabled"] else "Disabled"
    manual = configuration["global"]["mandatoryManualApproval"]
    if manual:
        mode = {"Automatic": "ManualApproval", "ManualPublication": "FullyManual"}.get(mode, mode)
    signing_gate, publication_gate = (
        ("automatic" if options["signOnlyApproval"] == "Automatic" and not manual else "manual", "disabled")
        if mode == "SignOnly" else GATES[mode]
    )
    enrolled = context["binding_state"] == "enrolled"
    if signing_gate != "disabled" and not enrolled:
        fail("ENROLLMENT_REQUIRED")
    if "automatic" in (signing_gate, publication_gate) and not context["automatic_scope_authorized"]:
        fail("AUTOMATIC_SCOPE_REQUIRED")
    result = {
        "contract_version": 1, "revision_id": context["policy_revision_id"],
        "binding_id": context["binding_id"],
        "source_endpoint_revision_id": context["source_endpoint"]["revision_id"],
        "destination_endpoint_revision_id": context["destination_endpoint"]["revision_id"],
        "signing_profile_revision_id": context["signing_profile"]["revision_id"],
        "identity_profile_revision_id": context["identity_profile"]["revision_id"],
        "scope_revision_ids": scope_ids,
        "mode": mode, "signing_gate": signing_gate, "publication_gate": publication_gate,
        "enrollment": options["enrollment"], "enrolled": enrolled,
        "automatic_scope_authorized": context["automatic_scope_authorized"],
        "dco_mode": options["dco"], "history_rewrite": options["historyRewrite"],
        "require_known_author": options["requireKnownAuthor"],
        "approval_expiration_seconds": seconds(options["approvalExpiration"]),
        "author_policy": "preserve", "merge_commits": "Block", "pending_manual_hold": True,
        "ci": {"kind": "disabled"}, "host_verification": "report_only",
        "hard_denials": {name: True for name in ["repository_code_execution", "unconditional_force",
                          "unregistered_signing", "unsigned_publication", "tree_mutation", "auto_merge"]},
        "limits": configuration["global"]["limits"] | repository["limits"],
    }
    validate_effective_policy(result)
    return result


def make_context(configuration, *, source_ref="refs/heads/AgentFix/topic", binding=None,
                 include_binding=True, binding_state="enrolled", automatic_scope_authorized=False):
    """Build self-consistent *synthetic claims* for independent test fixtures."""
    configuration = normalize(configuration)
    repository = configuration["repositories"][0]
    patterns = [item for item in repository["overrides"] if matches(item["branch"], source_ref)]
    pattern = patterns[0] if patterns else None
    binding = deepcopy(binding or {}) if include_binding else None
    _, signing_alias, identity_alias = selections(configuration, repository, pattern, binding)
    same = endpoint_identity(repository["source"]["url"]) == endpoint_identity(repository["destination"]["url"])
    return {
        "contract_version": 1, "configuration_digest": digest(configuration, "configuration"),
        "policy_revision_id": uuid(16), "repository_alias": repository["id"],
        "registration_id": uuid(100), "binding_id": uuid(10),
        "source_ref": source_ref, "destination_ref": mapped_ref(repository, source_ref),
        "source_endpoint": {"repository_id": uuid(1), "endpoint_id": uuid(2),
                            "revision_id": uuid(3), "value": deepcopy(repository["source"])},
        "destination_endpoint": {"repository_id": uuid(1 if same else 5), "endpoint_id": uuid(2 if same else 6),
                                 "revision_id": uuid(7), "value": deepcopy(repository["destination"])},
        "signing_profile": {"profile_id": uuid(12), "revision_id": uuid(13),
                            "value": deepcopy(_profile(configuration, "signingProfiles", signing_alias))},
        "identity_profile": {"profile_id": uuid(14), "revision_id": uuid(15),
                             "value": deepcopy(_profile(configuration, "identityProfiles", identity_alias))},
        "scopes": {
            "global": {"revision_id": uuid(17), "value": deepcopy(configuration["global"])},
            "repository": {"revision_id": uuid(18), "value": deepcopy(repository)},
            "pattern": {"revision_id": uuid(20), "value": deepcopy(pattern)} if pattern else None,
            "binding": {"revision_id": uuid(19), "value": binding} if binding is not None else None,
        },
        "binding_state": binding_state, "automatic_scope_authorized": automatic_scope_authorized,
    }
