"""Executable examples of the Phase 0 authorization contract, not runtime tests."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import unittest

from canonical import (
    ContractError, DOMAINS, ROOT, canonical_bytes, decode_base64, digest,
    dco_message, parse_strict, schema_validate, validate_plan, validate_publication, validate_verification, resolved_transform,
)

FIXTURES = ROOT / "contracts" / "fixtures"


def fixture(name):
    return parse_strict((FIXTURES / name).read_bytes())


def mutate_leaves(value, path=()):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from mutate_leaves(item, path + (key,))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from mutate_leaves(item, path + (index,))
    else:
        yield path, value


def change_leaf(document, path, value):
    result = copy.deepcopy(document)
    target = result
    for item in path[:-1]:
        target = target[item]
    target[path[-1]] = value
    return result


class ApprovalContractTests(unittest.TestCase):
    def setUp(self):
        self.plan = fixture("plan-v1.json")
        self.publication = fixture("publication-v1.json")
        self.evidence = fixture("verification-v1.json")
        self.verifier_profile = fixture("verifier-profile-v1.json")

    def assert_rejected(self, code, action):
        with self.assertRaises(ContractError) as result:
            action()
        self.assertEqual(result.exception.code, code)

    def test_all_golden_vectors_and_exact_canonical_bytes(self):
        for vector in fixture("digest-vectors.json")["vectors"]:
            with self.subTest(name=vector["name"]):
                document = fixture(vector["document"])
                expected_bytes = (FIXTURES / vector["canonical_document"]).read_bytes()
                self.assertEqual(canonical_bytes(document), expected_bytes)
                self.assertEqual(digest(document, vector["domain"]), vector["expected_digest"])
                # Independent concatenation/hash verifies the prefix and byte boundary.
                self.assertEqual(
                    "sha256:" + hashlib.sha256(DOMAINS[vector["domain"]] + expected_bytes).hexdigest(),
                    vector["expected_digest"],
                )
                if vector["domain"] == "signing-plan":
                    validate_plan(document)
                elif vector["domain"] == "publication":
                    validate_publication(document, self.plan, self.evidence, self.verifier_profile)
                elif vector["domain"] == "verification":
                    validate_verification(document, self.plan, self.verifier_profile)
                elif vector["domain"] == "verifier-profile":
                    schema_validate(document, "verifier-profile.schema.json")
                else:
                    schema_validate(document, "transform.schema.json")

    def test_known_restricted_canonical_encoding(self):
        value = {"z": [True, None, 9007199254740991], "a": "\u000f\b\t\n\f\r/\\\"\u2028\U0001f512"}
        expected = '{"a":"\\u000f\\b\\t\\n\\f\\r/\\\\\\"\u2028\U0001f512","z":[true,null,9007199254740991]}'
        self.assertEqual(canonical_bytes(value), expected.encode("utf-8"))

    def test_whitespace_and_member_order_do_not_change_digest(self):
        reversed_plan = dict(reversed(list(self.plan.items())))
        pretty = json.dumps(reversed_plan, indent=7).encode()
        self.assertEqual(validate_plan(parse_strict(pretty)), validate_plan(self.plan))

    def test_array_order_does_change_digest(self):
        changed = copy.deepcopy(self.plan)
        changed["eligible_source_oids"].reverse()
        self.assertNotEqual(digest(changed, "signing-plan"), digest(self.plan, "signing-plan"))

    def test_domains_are_not_interchangeable(self):
        self.assertEqual(len({digest(self.plan, domain) for domain in DOMAINS}), len(DOMAINS))
        self.assert_rejected("UNKNOWN_DIGEST_DOMAIN", lambda: digest(self.plan, "unknown"))

    def test_every_signing_and_publication_leaf_is_digest_bound(self):
        for document, domain in [(self.plan, "signing-plan"), (self.publication, "publication")]:
            original_digest = digest(document, domain)
            for path, value in mutate_leaves(document):
                changed = value + "x" if isinstance(value, str) else (value + 1 if type(value) is int else True)
                with self.subTest(domain=domain, path=path):
                    self.assertNotEqual(digest(change_leaf(document, path, changed), domain), original_digest)

    def test_duplicate_keys_including_escaped_names_rejected(self):
        for data in [b'{"a":1,"a":2}', b'{"nested":{"a":1,"\\u0061":2}}']:
            with self.subTest(data=data):
                self.assert_rejected("DUPLICATE_MEMBER", lambda: parse_strict(data))

    def test_numeric_profile_rejected_before_schema(self):
        for data, code in [
            (b'{"n":1.0}', "FLOAT_FORBIDDEN"), (b'{"n":1e0}', "FLOAT_FORBIDDEN"),
            (b'{"n":NaN}', "NONFINITE_FORBIDDEN"), (b'{"n":Infinity}', "NONFINITE_FORBIDDEN"),
            (b'{"n":-0}', "NONCANONICAL_INTEGER"), (b'{"n":9007199254740992}', "INTEGER_RANGE"),
        ]:
            with self.subTest(data=data):
                self.assert_rejected(code, lambda: parse_strict(data))
        self.assert_rejected("UNSUPPORTED_JSON_TYPE", lambda: canonical_bytes({"x": 1.0}))

    def test_invalid_utf8_bom_surrogate_and_member_name_rejected(self):
        for data, code in [
            (b'"\xff"', "INVALID_JSON"), (b'\xef\xbb\xbf{}', "BOM_FORBIDDEN"),
            (b'{"x":"\\ud800"}', "UNICODE_SCALAR_REQUIRED"),
            ('{"\u00e9":1}'.encode(), "ASCII_MEMBER_REQUIRED"),
        ]:
            with self.subTest(data=data):
                self.assert_rejected(code, lambda: parse_strict(data))

    def test_unicode_values_are_not_normalized(self):
        self.assertNotEqual(canonical_bytes({"x": "\u00e9"}), canonical_bytes({"x": "e\u0301"}))

    def test_document_size_and_depth_are_bounded(self):
        self.assert_rejected("DOCUMENT_SIZE", lambda: parse_strict(b" " * (16 * 1024 * 1024 + 1)))
        for container in (lambda value: [value], lambda value: {"child": value}):
            nested = 0  # root depth 1; 31 wrappers place the scalar at depth 32
            for _ in range(31):
                nested = container(nested)
            accepted = canonical_bytes(nested)
            self.assertEqual(parse_strict(accepted), nested)
            too_deep = container(nested)
            self.assert_rejected("DOCUMENT_DEPTH", lambda: canonical_bytes(too_deep))
            self.assert_rejected("DOCUMENT_DEPTH", lambda: parse_strict(json.dumps(too_deep).encode()))

    def test_unknown_or_missing_fields_are_not_ignored(self):
        changed = copy.deepcopy(self.plan)
        changed["force"] = True
        self.assert_rejected("SCHEMA_INVALID", lambda: validate_plan(changed))
        del changed["force"]
        del changed["authorization"]["scope"]
        self.assert_rejected("SCHEMA_INVALID", lambda: validate_plan(changed))

    def test_absence_is_distinct_from_present_destination(self):
        absent = fixture("plan-new-destination-v1.json")
        validate_plan(absent)
        changed = copy.deepcopy(absent)
        changed["destination"]["expected"]["oid"] = changed["base_oid"]
        self.assert_rejected("SCHEMA_INVALID", lambda: validate_plan(changed))

    def test_prefix_selection_keeps_observed_head_but_is_exact(self):
        prefix = fixture("plan-prefix-v1.json")
        validate_plan(prefix)
        self.assertNotEqual(prefix["observed_source_head_oid"], prefix["selected_source_head_oid"])
        changed = copy.deepcopy(self.plan)
        changed["commits"] = changed["commits"][1:]
        self.assert_rejected("NONCONTIGUOUS_SELECTION", lambda: validate_plan(changed))

    def test_source_and_destination_parent_chain_must_match(self):
        for path, value, code in [
            (("commits", 1, "source_parent_oid"), self.plan["base_oid"], "SOURCE_PARENT_MISMATCH"),
            (("commits", 1, "destination_parent"), {"kind": "anchor"}, "DESTINATION_PARENT_MISMATCH"),
            (("destination", "expected", "oid"), self.plan["base_oid"], "DESTINATION_ANCHOR_MISMATCH"),
        ]:
            with self.subTest(path=path):
                self.assert_rejected(code, lambda: validate_plan(change_leaf(self.plan, path, value)))

    def test_raw_metadata_preserved_and_base64_unique(self):
        self.assertEqual(decode_base64("/w=="), b"\xff")
        self.assert_rejected("BASE64_NONCANONICAL", lambda: decode_base64("/x=="))
        self.assert_rejected("BASE64_INVALID", lambda: decode_base64("YQ==\n"))
        changed = copy.deepcopy(self.plan)
        changed["commits"][0]["output_message_b64"] = base64.b64encode(b"Altered\n").decode()
        self.assert_rejected("MESSAGE_CHANGED", lambda: validate_plan(changed))
        changed = copy.deepcopy(self.plan)
        changed["commits"][0]["output_author_b64"] = base64.b64encode(b"Different <other@example.test> 1 +0000").decode()
        self.assert_rejected("AUTHOR_CHANGED", lambda: validate_plan(changed))

    def test_dco_addition_is_an_exact_planned_transform(self):
        plan = copy.deepcopy(self.plan)
        identity = b"Example Signer <signer@example.test>"
        plan["dco"] = {"mode": "AttestOnApproval", "attestor_identity_b64": base64.b64encode(identity).decode()}
        plan["message_policy"] = "dco_append"
        for commit in plan["commits"]:
            commit["output_message_b64"] = base64.b64encode(dco_message(decode_base64(commit["source_message_b64"]), identity)).decode()
        validate_plan(plan)
        plan["commits"][0]["output_message_b64"] = plan["commits"][0]["source_message_b64"]
        self.assert_rejected("DCO_TRANSFORM_MISMATCH", lambda: validate_plan(plan))
        # The fixture validates the proposed bytes; it deliberately produces no consent record.

    def test_fixed_commit_time_and_expiration_window(self):
        changed = copy.deepcopy(self.plan)
        changed["commits"][0]["committer_time"] += 1
        self.assert_rejected("COMMITTER_TIME_OUTSIDE_PLAN", lambda: validate_plan(changed))
        changed = copy.deepcopy(self.plan)
        changed["authorization"]["expires_at"] = changed["authorization"]["created_at"]
        self.assert_rejected("APPROVAL_WINDOW_INVALID", lambda: validate_plan(changed))

    def test_renewal_can_retain_exact_prior_transform_but_changes_authorization(self):
        renewed = copy.deepcopy(self.plan)
        renewed["plan_id"] = "00000000-0000-4000-8000-000000000099"
        renewed["authorization"]["created_at"] += 60
        renewed["authorization"]["expires_at"] += 60
        self.assertNotEqual(validate_plan(renewed), validate_plan(self.plan))
        self.assertEqual(renewed["commits"], self.plan["commits"])
        self.assertEqual(
            digest(resolved_transform(renewed, 0, renewed["destination_anchor_oid"]), "commit-transform"),
            digest(resolved_transform(self.plan, 0, self.plan["destination_anchor_oid"]), "commit-transform"),
        )
        self.assert_rejected("VERIFICATION_PLAN_MISMATCH", lambda: validate_verification(self.evidence, renewed, self.verifier_profile))

    def test_original_signature_reuse_requires_unchanged_parent(self):
        plan = fixture("plan-new-destination-v1.json")
        for commit in plan["commits"]:
            commit["action"] = "reuse"
            commit["reuse_oid"] = commit["source_oid"]
            commit["committer_time"] = 1000  # original source metadata, not new signing time
        validate_plan(plan)
        plan["commits"][0]["action"] = "rebuild"
        plan["commits"][0]["reuse_oid"] = None
        plan["commits"][0]["committer_time"] = plan["authorization"]["created_at"]
        self.assert_rejected("ORIGINAL_SIGNATURE_NOT_REUSABLE", lambda: validate_plan(plan))

    def test_nil_identifiers_and_zero_oid_sentinels_rejected(self):
        changed = change_leaf(self.plan, ("plan_id",), "00000000-0000-0000-0000-000000000000")
        self.assert_rejected("SCHEMA_INVALID", lambda: validate_plan(changed))
        changed = change_leaf(self.plan, ("base_oid", "hex"), "0" * 40)
        self.assert_rejected("OID_ZERO", lambda: validate_plan(changed))

    def test_dco_duplicate_or_unsupported_bytes_rejected(self):
        identity = b"Example <example@example.test>"
        self.assert_rejected("DCO_ALREADY_PRESENT", lambda: dco_message(b"A\n\nSigned-off-by: " + identity + b"\n", identity))
        self.assert_rejected("DCO_ENCODING_UNSUPPORTED", lambda: dco_message(b"\xff", identity))

    def test_sha256_object_format_is_representable_but_not_executable_in_v1(self):
        oid = {"algorithm": "sha256", "hex": "a" * 64}
        changed = change_leaf(self.plan, ("base_oid",), oid)
        schema_validate(changed, "plan.schema.json")
        self.assert_rejected("OBJECT_FORMAT_UNSUPPORTED", lambda: validate_plan(changed))

    def test_ref_self_mapping_and_git_metacharacters_rejected(self):
        for value in ["refs/heads/a..b", "refs/heads/a.lock", "refs/heads/a@{b", "refs/heads/.hidden", "refs/heads/a?b"]:
            changed = change_leaf(self.plan, ("source", "ref"), value)
            self.assert_rejected("REF_INVALID", lambda: validate_plan(changed))
        changed = copy.deepcopy(self.plan)
        changed["destination"]["endpoint_identity"] = changed["source"]["endpoint_identity"]
        changed["destination"]["ref"] = changed["source"]["ref"]
        self.assert_rejected("REF_SELF_MAPPING", lambda: validate_plan(changed))

    def test_publication_cannot_change_destination_range_or_result(self):
        for path, value, code in [
            (("destination", "ref"), "refs/heads/other", "PUBLICATION_PLAN_MISMATCH"),
            (("signing_plan_digest",), "sha256:" + "f" * 64, "SIGNING_DIGEST_MISMATCH"),
            (("mappings", 1, "signed_parent_oid"), self.plan["base_oid"], "SIGNED_PARENT_MISMATCH"),
            (("signed_head_oid",), self.plan["base_oid"], "SIGNED_HEAD_MISMATCH"),
            (("expires_at",), self.publication["expires_at"] + 1, "PUBLICATION_WINDOW_INVALID"),
        ]:
            with self.subTest(path=path):
                self.assert_rejected(code, lambda: validate_publication(change_leaf(self.publication, path, value), self.plan, self.evidence, self.verifier_profile))

    def test_verification_cannot_substitute_signer_or_plan(self):
        evidence = copy.deepcopy(self.evidence)
        evidence["results"][0]["signing_fingerprint"] = "F" * 40
        self.assert_rejected("SIGNER_FINGERPRINT_MISMATCH", lambda: validate_verification(evidence, self.plan, self.verifier_profile))
        evidence = copy.deepcopy(self.evidence)
        evidence["plan_id"] = "00000000-0000-4000-8000-000000000099"
        self.assert_rejected("VERIFICATION_PLAN_MISMATCH", lambda: validate_verification(evidence, self.plan, self.verifier_profile))
        pub = copy.deepcopy(self.publication)
        pub["verification_digest"] = "sha256:" + "f" * 64
        self.assert_rejected("VERIFICATION_DIGEST_MISMATCH", lambda: validate_publication(pub, self.plan, self.evidence, self.verifier_profile))

    def test_verification_binds_the_supplied_immutable_profile(self):
        evidence = copy.deepcopy(self.evidence)
        evidence["verifier_profile_digest"] = "sha256:" + "f" * 64
        self.assert_rejected("VERIFIER_PROFILE_MISMATCH", lambda: validate_verification(evidence, self.plan, self.verifier_profile))
        profile = copy.deepcopy(self.verifier_profile)
        profile["public_keyring_digest"] = "sha256:" + "f" * 64
        self.assert_rejected("VERIFIER_PROFILE_MISMATCH", lambda: validate_verification(self.evidence, self.plan, profile))
        self.assert_rejected("VERIFIER_PROFILE_MISMATCH", lambda: validate_publication(self.publication, self.plan, self.evidence, profile))
        profile = copy.deepcopy(self.verifier_profile)
        profile["trusted"] = True
        self.assert_rejected("SCHEMA_INVALID", lambda: validate_verification(self.evidence, self.plan, profile))

    def test_transform_binds_actual_parent_and_exact_metadata(self):
        original = resolved_transform(self.plan, 1, self.publication["mappings"][0]["signed_oid"])
        changed = resolved_transform(self.plan, 1, self.plan["destination_anchor_oid"])
        self.assertNotEqual(digest(original, "commit-transform"), digest(changed, "commit-transform"))
        self.assert_rejected("DESTINATION_PARENT_MISMATCH", lambda: resolved_transform(self.plan, 0, self.plan["base_oid"]))
        self.assert_rejected("COMMIT_INDEX_INVALID", lambda: resolved_transform(self.plan, 999, self.plan["base_oid"]))

    def test_sign_only_has_no_publication_capability(self):
        plan = copy.deepcopy(self.plan)
        plan["policy"]["mode"] = "SignOnly"
        plan["authorization"]["scope"] = "sign"
        pub = copy.deepcopy(self.publication)
        pub["signing_plan_digest"] = validate_plan(plan)
        self.assert_rejected("PUBLICATION_FORBIDDEN", lambda: validate_publication(pub, plan, self.evidence, self.verifier_profile))


if __name__ == "__main__":
    unittest.main()
