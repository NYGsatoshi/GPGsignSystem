"""Reference wire/digest contract; this is not the production signing engine."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
MAX_SAFE_INTEGER = (1 << 53) - 1
DOMAINS = {
    "signing-plan": b"GPGsignSystem\0signing-plan\0v1\0",
    "publication": b"GPGsignSystem\0publication\0v1\0",
    "verification": b"GPGsignSystem\0verification\0v1\0",
    "verifier-profile": b"GPGsignSystem\0verifier-profile\0v1\0",
    "effective-policy": b"GPGsignSystem\0effective-policy\0v1\0",
    "configuration": b"GPGsignSystem\0configuration\0v1\0",
    "commit-transform": b"GPGsignSystem\0commit-transform\0v1\0",
    "operation-intent": b"GPGsignSystem\0operation-intent\0v1\0",
    "audit-event": b"GPGsignSystem\0audit-event\0v1\0",
    "ipc-request": b"GPGsignSystem\0ipc-request\0v1\0",
}


class ContractError(ValueError):
    """Rejected input with a stable contract-specific reason."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _reject(code: str):
    raise ContractError(code)


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _reject("DUPLICATE_MEMBER")
        result[key] = value
    return result


def _integer(token):
    if token == "-0":
        _reject("NONCANONICAL_INTEGER")
    value = int(token)
    if abs(value) > MAX_SAFE_INTEGER:
        _reject("INTEGER_RANGE")
    return value


def _check(value, depth=1):
    if depth > 32:
        _reject("DOCUMENT_DEPTH")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if abs(value) > MAX_SAFE_INTEGER:
            _reject("INTEGER_RANGE")
        return
    if isinstance(value, str):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            _reject("UNICODE_SCALAR_REQUIRED")
        return
    if isinstance(value, list):
        for item in value:
            _check(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key.isascii():
                _reject("ASCII_MEMBER_REQUIRED")
            _check(key, depth + 1)
            _check(item, depth + 1)
        return
    _reject("UNSUPPORTED_JSON_TYPE")


def parse_strict(data: bytes):
    if not isinstance(data, bytes) or len(data) > MAX_DOCUMENT_BYTES:
        _reject("DOCUMENT_SIZE")
    if data.startswith(b"\xef\xbb\xbf"):
        _reject("BOM_FORBIDDEN")
    try:
        value = json.loads(
            data.decode("utf-8", errors="strict"),
            object_pairs_hook=_object,
            parse_int=_integer,
            parse_float=lambda _: _reject("FLOAT_FORBIDDEN"),
            parse_constant=lambda _: _reject("NONFINITE_FORBIDDEN"),
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        _reject("INVALID_JSON")
    _check(value)
    return value


def canonical_bytes(value) -> bytes:
    """JCS-compatible serialization only for the documented restricted profile."""
    _check(value)
    result = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    if len(result) > MAX_DOCUMENT_BYTES:
        _reject("DOCUMENT_SIZE")
    return result


def digest(value, domain: str) -> str:
    if domain not in DOMAINS:
        _reject("UNKNOWN_DIGEST_DOMAIN")
    return "sha256:" + hashlib.sha256(DOMAINS[domain] + canonical_bytes(value)).hexdigest()


def schema_validate(value, filename: str):
    contracts = ROOT / "contracts"
    schemas = [json.loads(p.read_text()) for p in contracts.glob("*.schema.json")]
    registry = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema)) for schema in schemas
    )
    schema = json.loads((contracts / filename).read_text())
    errors = list(Draft202012Validator(schema, registry=registry).iter_errors(value))
    if errors:
        _reject("SCHEMA_INVALID")


def decode_base64(value: str) -> bytes:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, UnicodeError):
        _reject("BASE64_INVALID")
    if base64.b64encode(decoded).decode("ascii") != value:
        _reject("BASE64_NONCANONICAL")
    if len(decoded) > 1024 * 1024:
        _reject("METADATA_SIZE")
    return decoded


def _validate_ref(value: str):
    # Defensive lexical subset. Runtime MUST also use git check-ref-format.
    if (not value.startswith("refs/heads/") or value.endswith(("/", "."))
        or ".." in value or "@{" in value or "//" in value
        or re.search(r"[\x00-\x20\x7f~^:?*\[\\]", value)
        or any(part.startswith(".") or part.endswith(".lock") for part in value.split("/"))):
        _reject("REF_INVALID")


def _all_oids(value):
    if isinstance(value, dict):
        if set(value) == {"algorithm", "hex"}:
            yield value
        for item in value.values():
            yield from _all_oids(item)
    elif isinstance(value, list):
        for item in value:
            yield from _all_oids(item)


def _check_algorithms(value):
    if any(set(oid["hex"]) == {"0"} for oid in _all_oids(value)):
        _reject("OID_ZERO")
    if any(oid["algorithm"] != "sha1" for oid in _all_oids(value)):
        _reject("OBJECT_FORMAT_UNSUPPORTED")


def _valid_author(header: bytes):
    # This Phase 0 oracle checks header framing, not real Git object identity.
    if b"\n" in header or b"\r" in header or b"\0" in header:
        _reject("AUTHOR_HEADER_INVALID")
    if not re.fullmatch(rb"[^<>]+ <[^<>]+> -?[0-9]+ [+-][0-9]{4}", header):
        _reject("AUTHOR_HEADER_INVALID")


def dco_message(source: bytes, identity: bytes) -> bytes:
    if not identity or any(c in identity for c in (b"\n", b"\r", b"\0")):
        _reject("DCO_IDENTITY_INVALID")
    try:
        source.decode("utf-8")
        identity.decode("utf-8")
    except UnicodeError:
        _reject("DCO_ENCODING_UNSUPPORTED")
    trailer = b"Signed-off-by: " + identity + b"\n"
    if trailer.rstrip(b"\n") in source.splitlines():
        _reject("DCO_ALREADY_PRESENT")
    if source == b"" or source.endswith(b"\n\n"):
        separator = b""
    elif source.endswith(b"\n"):
        separator = b"\n"
    else:
        separator = b"\n\n"
    return source + separator + trailer


def validate_plan(plan):
    canonical_bytes(plan)
    schema_validate(plan, "plan.schema.json")
    _check_algorithms(plan)
    for endpoint in (plan["source"], plan["destination"]):
        _validate_ref(endpoint["ref"])
    if (plan["source"]["endpoint_identity"], plan["source"]["ref"]) == (
        plan["destination"]["endpoint_identity"], plan["destination"]["ref"]):
        _reject("REF_SELF_MAPPING")
    window = plan["authorization"]
    if window["expires_at"] <= window["created_at"]:
        _reject("APPROVAL_WINDOW_INVALID")
    commits = plan["commits"]
    eligible = plan["eligible_source_oids"]
    if [c["source_oid"] for c in commits] != eligible[:len(commits)]:
        _reject("NONCONTIGUOUS_SELECTION")
    if plan["observed_source_head_oid"] != eligible[-1]:
        _reject("SNAPSHOT_HEAD_MISMATCH")
    if plan["selected_source_head_oid"] != commits[-1]["source_oid"]:
        _reject("SELECTED_HEAD_MISMATCH")
    expected = plan["destination"]["expected"]
    if expected["kind"] == "present" and expected["oid"] != plan["destination_anchor_oid"]:
        _reject("DESTINATION_ANCHOR_MISMATCH")
    if expected["kind"] == "absent" and (
        plan["source_anchor_oid"] != plan["base_oid"]
        or plan["destination_anchor_oid"] != plan["base_oid"]):
        _reject("NEW_BINDING_ANCHOR_MISMATCH")
    source_parent = plan["source_anchor_oid"]
    prior_source = None
    reusable_parent = plan["destination_anchor_oid"]
    dco = plan["dco"]
    attestor = None
    if dco["attestor_identity_b64"] is not None:
        attestor = decode_base64(dco["attestor_identity_b64"])
        if not re.fullmatch(rb"[^<>\r\n\0]+ <[^<>\r\n\0]+>", attestor):
            _reject("DCO_IDENTITY_INVALID")
    for commit in commits:
        if commit["source_parent_oid"] != source_parent:
            _reject("SOURCE_PARENT_MISMATCH")
        parent = commit["destination_parent"]
        expected_parent = {"kind": "anchor"} if prior_source is None else {
            "kind": "prior", "source_oid": prior_source,
        }
        if parent != expected_parent:
            _reject("DESTINATION_PARENT_MISMATCH")
        if commit["action"] == "rebuild" and commit["committer_time"] > window["created_at"]:
            _reject("COMMITTER_TIME_OUTSIDE_PLAN")
        tz = commit["committer_timezone"]
        if tz[1:3] == "14" and tz[3:] != "00":
            _reject("TIMEZONE_INVALID")
        source_author = decode_base64(commit["source_author_b64"])
        output_author = decode_base64(commit["output_author_b64"])
        source_message = decode_base64(commit["source_message_b64"])
        output_message = decode_base64(commit["output_message_b64"])
        _valid_author(source_author)
        if output_author != source_author:
            _reject("AUTHOR_CHANGED")
        if plan["message_policy"] == "preserve":
            if output_message != source_message:
                _reject("MESSAGE_CHANGED")
        elif output_message != dco_message(source_message, attestor):
            _reject("DCO_TRANSFORM_MISMATCH")
        if commit["action"] == "reuse":
            if (commit["reuse_oid"] != commit["source_oid"]
                or reusable_parent != source_parent
                or output_message != source_message):
                _reject("ORIGINAL_SIGNATURE_NOT_REUSABLE")
            reusable_parent = commit["source_oid"]
        else:
            reusable_parent = None  # not knowable until the approved object is signed
        source_parent = commit["source_oid"]
        prior_source = commit["source_oid"]
    return digest(plan, "signing-plan")


def validate_verification(evidence, plan, verifier_profile):
    """Check evidence linkage; the supplied profile must come from trusted storage."""
    plan_digest = validate_plan(plan)
    canonical_bytes(verifier_profile)
    schema_validate(verifier_profile, "verifier-profile.schema.json")
    canonical_bytes(evidence)
    schema_validate(evidence, "verification.schema.json")
    _check_algorithms(evidence)
    if evidence["plan_id"] != plan["plan_id"] or evidence["signing_plan_digest"] != plan_digest:
        _reject("VERIFICATION_PLAN_MISMATCH")
    if evidence["verifier_profile_digest"] != digest(verifier_profile, "verifier-profile"):
        _reject("VERIFIER_PROFILE_MISMATCH")
    if not plan["authorization"]["created_at"] <= evidence["verified_at"] < plan["authorization"]["expires_at"]:
        _reject("VERIFICATION_TIME_INVALID")
    if len(evidence["results"]) != len(plan["commits"]):
        _reject("VERIFICATION_RANGE_MISMATCH")
    parent = plan["destination_anchor_oid"]
    for result, commit in zip(evidence["results"], plan["commits"]):
        if (result["source_oid"] != commit["source_oid"] or result["tree_oid"] != commit["tree_oid"]
            or result["signed_parent_oid"] != parent):
            _reject("VERIFICATION_MAPPING_MISMATCH")
        if (result["primary_fingerprint"] != plan["signing"]["primary_fingerprint"]
            or result["signing_fingerprint"] != plan["signing"]["signing_fingerprint"]):
            _reject("SIGNER_FINGERPRINT_MISMATCH")
        if commit["action"] == "reuse" and result["signed_oid"] != commit["reuse_oid"]:
            _reject("REUSE_RESULT_MISMATCH")
        parent = result["signed_oid"]
    return digest(evidence, "verification")


def validate_publication(publication, plan, evidence, verifier_profile):
    plan_digest = validate_plan(plan)
    canonical_bytes(publication)
    schema_validate(publication, "publication.schema.json")
    _check_algorithms(publication)
    for field in ("plan_id", "binding_id", "history_epoch_id", "destination"):
        if publication[field] != plan[field]:
            _reject("PUBLICATION_PLAN_MISMATCH")
    if publication["signing_plan_digest"] != plan_digest:
        _reject("SIGNING_DIGEST_MISMATCH")
    if publication["policy_revision_id"] != plan["policy"]["revision_id"]:
        _reject("POLICY_REVISION_MISMATCH")
    if not (plan["authorization"]["created_at"] <= publication["created_at"]
            < publication["expires_at"] <= plan["authorization"]["expires_at"]):
        _reject("PUBLICATION_WINDOW_INVALID")
    mappings = publication["mappings"]
    if len(mappings) != len(plan["commits"]):
        _reject("PUBLICATION_RANGE_MISMATCH")
    parent = plan["destination_anchor_oid"]
    for mapping, commit in zip(mappings, plan["commits"]):
        if mapping["source_oid"] != commit["source_oid"] or mapping["tree_oid"] != commit["tree_oid"]:
            _reject("PUBLICATION_MAPPING_MISMATCH")
        if mapping["signed_parent_oid"] != parent:
            _reject("SIGNED_PARENT_MISMATCH")
        if commit["action"] == "reuse" and mapping["signed_oid"] != commit["reuse_oid"]:
            _reject("REUSE_RESULT_MISMATCH")
        parent = mapping["signed_oid"]
    if publication["signed_head_oid"] != parent:
        _reject("SIGNED_HEAD_MISMATCH")
    # The immutable envelope and its authorization differ: SignOnly can never publish.
    if plan["policy"]["mode"] == "SignOnly":
        _reject("PUBLICATION_FORBIDDEN")
    evidence_digest = validate_verification(evidence, plan, verifier_profile)
    if publication["verification_digest"] != evidence_digest:
        _reject("VERIFICATION_DIGEST_MISMATCH")
    if evidence["verified_at"] > publication["created_at"]:
        _reject("VERIFICATION_TIME_INVALID")
    for mapping, result in zip(publication["mappings"], evidence["results"]):
        if any(result[field] != value for field, value in mapping.items()):
            _reject("VERIFICATION_RESULT_MISMATCH")
    return digest(publication, "publication")


def resolved_transform(plan, index, parent_oid):
    """Project a plan entry with a runtime-proven parent; this oracle has no Git DB."""
    validate_plan(plan)
    if type(index) is not int or not 0 <= index < len(plan["commits"]):
        _reject("COMMIT_INDEX_INVALID")
    entry = plan["commits"][index]
    if index == 0 and parent_oid != plan["destination_anchor_oid"]:
        _reject("DESTINATION_PARENT_MISMATCH")
    if entry["action"] == "reuse" and parent_oid != entry["source_parent_oid"]:
        _reject("ORIGINAL_SIGNATURE_NOT_REUSABLE")
    descriptor = {
        "contract_version": 1,
        "transform_version": plan["transform_version"],
        "source_oid": entry["source_oid"],
        "tree_oid": entry["tree_oid"],
        "parent_oids": [parent_oid],
        "output_author_b64": entry["output_author_b64"],
        "output_message_b64": entry["output_message_b64"],
        "identity": plan["identity"],
        "committer_time": entry["committer_time"],
        "committer_timezone": entry["committer_timezone"],
        "signing": plan["signing"],
        "action": entry["action"],
        "reuse_oid": entry["reuse_oid"],
    }
    schema_validate(descriptor, "transform.schema.json")
    _check_algorithms(descriptor)
    return descriptor
