"""Independent semantic checks for offline policy resolution, not authorization."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from canonical import ContractError, canonical_bytes, digest
from config_reference import ConfigError, normalize
from policy_resolution_reference import make_context, parse_context, resolve, uuid, validate_context

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "crates/gpgsign-config/tests/fixtures"


def example():
    return json.loads((FIXTURES / "policy-resolution-config-v1.json").read_text(encoding="utf-8"))


class PolicyResolutionTests(unittest.TestCase):
    def reject(self, configuration, context, code):
        with self.assertRaises(ContractError) as caught:
            resolve(configuration, context)
        self.assertEqual(caught.exception.code, code)

    def test_existing_published_policy_is_derived_exactly(self):
        configuration = example()
        result = resolve(configuration, make_context(configuration))
        self.assertEqual(canonical_bytes(result), (ROOT / "contracts/fixtures/effective-policy-v1.canonical.json").read_bytes())
        self.assertEqual(digest(result, "effective-policy"), (ROOT / "contracts/fixtures/effective-policy-v1.digest.txt").read_text().strip())

    def test_mode_and_mandatory_gate_truth_table(self):
        expected = {
            ("Automatic", False): ("Automatic", "automatic", "automatic"),
            ("Automatic", True): ("ManualApproval", "manual", "covered_by_signing_approval"),
            ("ManualApproval", False): ("ManualApproval", "manual", "covered_by_signing_approval"),
            ("ManualApproval", True): ("ManualApproval", "manual", "covered_by_signing_approval"),
            ("ManualPublication", False): ("ManualPublication", "automatic", "manual"),
            ("ManualPublication", True): ("FullyManual", "manual", "manual"),
            ("FullyManual", False): ("FullyManual", "manual", "manual"),
            ("FullyManual", True): ("FullyManual", "manual", "manual"),
            ("SignOnly", False): ("SignOnly", "automatic", "disabled"),
            ("SignOnly", True): ("SignOnly", "manual", "disabled"),
            ("MonitorOnly", False): ("MonitorOnly", "disabled", "disabled"),
            ("MonitorOnly", True): ("MonitorOnly", "disabled", "disabled"),
            ("Disabled", False): ("Disabled", "disabled", "disabled"),
            ("Disabled", True): ("Disabled", "disabled", "disabled"),
        }
        for (mode, mandatory), wanted in expected.items():
            with self.subTest(mode=mode, mandatory=mandatory):
                configuration = example()
                configuration["global"]["mandatoryManualApproval"] = mandatory
                context = make_context(configuration, binding={"mode": mode, "policy": {"signOnlyApproval": "Automatic"}}, automatic_scope_authorized=True)
                result = resolve(configuration, context)
                self.assertEqual(tuple(result[name] for name in ["mode", "signing_gate", "publication_gate"]), wanted)

    def test_missing_policy_fields_use_the_recorded_defaults(self):
        configuration = example()
        configuration["repositories"][0]["policy"] = {}
        result = resolve(configuration, make_context(configuration, include_binding=False))
        self.assertEqual(result["enrollment"], "PatternDiscovery")
        self.assertEqual(result["history_rewrite"], "RequireApproval")
        self.assertEqual(result["dco_mode"], "Preserve")
        self.assertIs(result["require_known_author"], True)
        self.assertEqual(result["approval_expiration_seconds"], 86400)
        self.assertEqual(result["scope_revision_ids"], [uuid(17), uuid(18)])

    def test_disabled_global_default_is_not_an_emergency_pause(self):
        configuration = example()
        configuration["global"]["mode"] = "Disabled"
        configuration["repositories"][0]["policy"]["mode"] = "Automatic"
        context = make_context(configuration, automatic_scope_authorized=True)
        self.assertEqual(resolve(configuration, context)["mode"], "Automatic")

    def test_disabled_repository_is_a_non_overridable_floor(self):
        configuration = example()
        configuration["repositories"][0]["enabled"] = False
        context = make_context(configuration, binding={"mode": "Automatic"}, binding_state="pending")
        result = resolve(configuration, context)
        self.assertEqual(result["mode"], "Disabled")
        self.assertEqual(result["signing_gate"], "disabled")
        self.assertFalse(result["enrolled"])

    def test_branch_binding_precedence_and_scope_order(self):
        configuration = example()
        configuration["repositories"][0]["overrides"] = [{"branch": "AgentFix/*", "mode": "FullyManual", "policy": {"approvalExpiration": "1h"}}]
        context = make_context(configuration, binding={"mode": "SignOnly", "policy": {"approvalExpiration": "10m"}})
        result = resolve(configuration, context)
        self.assertEqual((result["mode"], result["signing_gate"], result["publication_gate"]), ("SignOnly", "manual", "disabled"))
        self.assertEqual(result["approval_expiration_seconds"], 600)
        self.assertEqual(result["scope_revision_ids"], [uuid(17), uuid(18), uuid(20), uuid(19)])

    def test_final_manual_gate_does_not_require_unused_automatic_claim(self):
        configuration = example()
        configuration["global"]["mandatoryManualApproval"] = True
        context = make_context(configuration, binding={"mode": "Automatic"}, automatic_scope_authorized=False)
        result = resolve(configuration, context)
        self.assertEqual(result["mode"], "ManualApproval")
        self.assertFalse(result["automatic_scope_authorized"])

    def test_binding_state_is_not_inferred_from_a_mode_or_alias(self):
        configuration = example()
        self.reject(configuration, make_context(configuration, binding_state="pending"), "ENROLLMENT_REQUIRED")
        for state in ["suspended", "retired"]:
            self.reject(configuration, make_context(configuration, binding={"mode": "Disabled"}, binding_state=state), "BINDING_INACTIVE")
        self.reject(configuration, make_context(configuration, binding={"mode": "Automatic"}), "AUTOMATIC_SCOPE_REQUIRED")

    def test_same_resource_can_have_distinct_role_credentials_and_revisions(self):
        configuration = example()
        repository = configuration["repositories"][0]
        repository["source"]["credentialRef"] = "read-access"
        repository["destination"] = {"url": repository["source"]["url"], "credentialRef": "write-access"}
        context = make_context(configuration)
        result = resolve(configuration, context)
        self.assertEqual(context["source_endpoint"]["endpoint_id"], context["destination_endpoint"]["endpoint_id"])
        self.assertNotEqual(result["source_endpoint_revision_id"], result["destination_endpoint_revision_id"])
        context["destination_endpoint"]["revision_id"] = context["source_endpoint"]["revision_id"]
        self.reject(configuration, context, "REGISTRATION_CONFLICT")

    def test_scope_and_profile_revision_roles_cannot_alias(self):
        configuration = example()
        context = make_context(configuration)
        context["scopes"]["binding"]["revision_id"] = context["scopes"]["global"]["revision_id"]
        self.reject(configuration, context, "SCOPE_MISMATCH")
        context = make_context(configuration)
        context["signing_profile"]["revision_id"] = context["source_endpoint"]["revision_id"]
        self.reject(configuration, context, "REGISTRATION_CONFLICT")

    def test_concrete_capture_is_revalidated_after_substitution(self):
        configuration = example()
        configuration["repositories"][0]["mappings"] = [{"source": "Agent*", "destination": "fix/*"}]
        context = make_context(configuration, source_ref="refs/heads/Agenttopic")
        context["source_ref"] = "refs/heads/Agent.foo"
        self.reject(configuration, context, "REF_PATTERN_INVALID")

    def test_matching_is_case_sensitive_and_preserves_unicode_suffix(self):
        configuration = example()
        configuration["repositories"][0]["overrides"] = [{"branch": "AgentFix/Topic", "mode": "FullyManual"}]
        lower = make_context(configuration, source_ref="refs/heads/AgentFix/topic")
        upper = make_context(configuration, source_ref="refs/heads/AgentFix/Topic")
        self.assertEqual(resolve(configuration, lower)["mode"], "ManualApproval")
        self.assertEqual(resolve(configuration, upper)["mode"], "FullyManual")
        unicode = make_context(configuration, source_ref="refs/heads/AgentFix/日本語/e\u0301/topic")
        self.assertEqual(unicode["destination_ref"], "refs/heads/fix/日本語/e\u0301/topic")
        resolve(configuration, unicode)

    def test_binding_selected_profiles_receive_capability_and_author_checks(self):
        configuration = example()
        configuration["signingProfiles"].append({"id": "future-key", "provider": "openpgp", "fingerprint": "A" * 64})
        context = make_context(configuration, binding={"signingProfile": "future-key"})
        self.reject(configuration, context, "FINGERPRINT_UNSUPPORTED")
        identity = deepcopy(configuration["identityProfiles"][0])
        identity.update(id="empty-authors", allowedAuthors=[])
        configuration["identityProfiles"].append(identity)
        context = make_context(configuration, binding={"identityProfile": "empty-authors"})
        self.reject(configuration, context, "AUTHOR_ALLOWLIST_REQUIRED")
        context = make_context(configuration, binding={"identityProfile": "empty-authors", "policy": {"requireKnownAuthor": False}})
        self.assertFalse(resolve(configuration, context)["require_known_author"])

    def test_full_snapshots_and_configuration_digest_must_match(self):
        configuration = example()
        context = make_context(configuration)
        context["configuration_digest"] = "sha256:" + "a" * 64
        self.reject(configuration, context, "CONFIGURATION_MISMATCH")
        context = make_context(configuration)
        context["scopes"]["global"]["value"]["approvalExpiration"] = "24h"
        self.reject(configuration, context, "SNAPSHOT_MISMATCH")

    def test_context_aliases_uuids_and_person_fields_are_whole_strings(self):
        configuration = example()
        for mutate in [
            lambda c: c.update(repository_alias="example\n"),
            lambda c: c.update(registration_id=uuid(100) + "\n"),
            lambda c: c["source_endpoint"]["value"].update(credentialRef="credential\n"),
            lambda c: c["identity_profile"]["value"]["committer"].update(name="Synthetic\n"),
        ]:
            context = make_context(configuration)
            mutate(context)
            with self.assertRaises((ConfigError, ContractError)):
                validate_context(context)

    def test_context_input_is_bounded_and_strict_json_only(self):
        data = json.dumps(make_context(example())).encode("utf-8")
        bounded = data + b" " * (1_048_576 - len(data))
        parse_context(bounded)
        with self.assertRaises(ContractError) as caught:
            parse_context(bounded + b" ")
        self.assertEqual(caught.exception.code, "DOCUMENT_SIZE")
        for invalid in [b"{} {}", b"version: 1", b'{"x":1,"x":2}', b'{"x":1.0}', b'{"x":-0}', b'\xef\xbb\xbf{}']:
            with self.assertRaises((ConfigError, ContractError)):
                parse_context(invalid)

    def test_resolution_is_pure_and_dco_selection_does_not_fabricate_consent(self):
        configuration = example()
        context = make_context(configuration, binding={"policy": {"dco": "AttestOnApproval"}})
        before = deepcopy((configuration, context))
        result = resolve(configuration, context)
        self.assertEqual((configuration, context), before)
        self.assertEqual(result["dco_mode"], "AttestOnApproval")
        self.assertNotIn("dco_attestation", result)
        self.assertTrue(result["pending_manual_hold"])
        self.assertEqual(result, resolve(configuration, context))

    def test_committed_corpus_matches_independent_derivation(self):
        corpus = json.loads((FIXTURES / "policy-resolution-v1.json").read_text(encoding="utf-8"))
        for item in corpus["accepted"]:
            with self.subTest(name=item["name"]):
                policy = resolve(item["configuration"], item["context"])
                self.assertEqual(canonical_bytes(policy).decode("utf-8"), item["canonical"])
                self.assertEqual(digest(policy, "effective-policy"), item["digest"])
        for item in corpus["rejected"]:
            with self.subTest(name=item["name"]):
                self.reject(item["configuration"], item["context"], item["code"])


if __name__ == "__main__":
    unittest.main()
