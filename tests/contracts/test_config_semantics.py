"""Focused normative regressions for configuration reference semantics.

All endpoints, identities and fingerprints are synthetic. These tests perform
no file enrollment, provider lookup, policy activation or signing.
"""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from canonical import ContractError, canonical_bytes
from config_reference import ConfigError, normalize, validate, validate_effective_policy


ROOT = Path(__file__).resolve().parents[2]


class ConfigurationSemanticTests(unittest.TestCase):
    def setUp(self):
        self.example = json.loads((ROOT / "examples/config.valid.json").read_text(encoding="utf-8"))

    def test_global_limits_are_consistent_without_repositories(self):
        self.example["repositories"] = []
        validate(self.example)
        for change in [
            {"cacheBytesPerRepository": 100_000_000_000},
            {"fetchGrowthBytes": 100_000_000_000},
        ]:
            value = deepcopy(self.example)
            value["global"]["limits"].update(change)
            with self.subTest(change=change), self.assertRaises(ConfigError):
                validate(value)

    def test_repository_limits_compare_its_own_total(self):
        self.example["repositories"][0]["limits"] = {"cacheBytesTotal": 8 * 1024**3}
        with self.assertRaises(ConfigError):
            validate(self.example)
        self.example["repositories"][0]["limits"]["cacheBytesPerRepository"] = 8 * 1024**3
        validate(self.example)

    def test_enabled_default_primary_and_subkey_require_supported_width(self):
        for field in ["fingerprint", "signingSubkeyFingerprint"]:
            value = deepcopy(self.example)
            value["signingProfiles"][0][field] = "a" * 64
            validate(value)  # Disabled staging can retain the future spelling.
            value["repositories"][0]["enabled"] = True
            with self.subTest(field=field), self.assertRaises(ConfigError):
                validate(value)

    def test_enabled_override_primary_and_subkey_require_supported_width(self):
        self.example["repositories"][0]["enabled"] = True
        for field in ["fingerprint", "signingSubkeyFingerprint"]:
            value = deepcopy(self.example)
            other = deepcopy(value["signingProfiles"][0])
            other.update(id="future-profile")
            other[field] = "b" * 64
            value["signingProfiles"].append(other)
            value["repositories"][0]["overrides"][0]["signingProfile"] = other["id"]
            with self.subTest(field=field), self.assertRaises(ConfigError):
                validate(value)

    def test_override_author_requirement_uses_inherited_policy_and_selected_identity(self):
        self.example["repositories"][0]["enabled"] = True
        other = deepcopy(self.example["identityProfiles"][0])
        other.update(id="empty-author-profile", allowedAuthors=[])
        self.example["identityProfiles"].append(other)
        override = self.example["repositories"][0]["overrides"][0]
        override["identityProfile"] = other["id"]
        with self.assertRaises(ConfigError):
            validate(self.example)
        override["policy"] = {"requireKnownAuthor": False}
        validate(self.example)

    def test_override_can_tighten_author_requirement_from_default_false(self):
        repository = self.example["repositories"][0]
        repository["enabled"] = True
        repository["policy"]["requireKnownAuthor"] = False
        self.example["identityProfiles"][0]["allowedAuthors"] = []
        validate(self.example)
        repository["overrides"][0]["policy"] = {"requireKnownAuthor": True}
        with self.assertRaises(ConfigError):
            validate(self.example)

    def test_aliases_require_complete_matches(self):
        for collection in ["signingProfiles", "identityProfiles", "repositories"]:
            value = deepcopy(self.example)
            value[collection][0]["id"] += "\n"
            with self.subTest(collection=collection), self.assertRaises(ConfigError):
                validate(value)
        for field in ["signingProfile", "identityProfile"]:
            value = deepcopy(self.example)
            value["repositories"][0]["overrides"][0][field] = "synthetic\n"
            with self.subTest(field=field), self.assertRaises(ConfigError):
                validate(value)

    def test_fingerprints_require_complete_matches(self):
        for field in ["fingerprint", "signingSubkeyFingerprint"]:
            value = deepcopy(self.example)
            value["signingProfiles"][0][field] = "a" * 40 + "\n"
            with self.subTest(field=field), self.assertRaises(ConfigError):
                validate(value)

    def test_endpoint_credential_aliases_require_complete_matches(self):
        for role in ["source", "destination", "upstream"]:
            value = deepcopy(self.example)
            value["repositories"][0][role]["credentialRef"] = "synthetic\n"
            with self.subTest(role=role), self.assertRaises(ConfigError):
                validate(value)
            value["repositories"][0][role]["credentialRef"] = "synthetic"
            validate(value)

    def test_every_identity_position_rejects_control_characters(self):
        for position in ["committer", "allowedAuthors", "dcoIdentity"]:
            for field in ["name", "email"]:
                for control in ["\0", "\t", "\r", "\n", "\x1f", "\x7f"]:
                    value = deepcopy(self.example)
                    person = value["identityProfiles"][0][position]
                    if isinstance(person, list):
                        person = person[0]
                    person[field] += control
                    with self.subTest(position=position, field=field, control=repr(control)), self.assertRaises(ConfigError):
                        validate(value)

    def test_identity_unicode_and_ordinary_spaces_are_preserved(self):
        name = " Synthetic e\u0301 🦀 "
        self.example["identityProfiles"][0]["committer"]["name"] = name
        normalized = normalize(self.example)
        self.assertEqual(normalized["identityProfiles"][0]["committer"]["name"], name)

    def test_protected_default_namespace_is_casefolded(self):
        for target in ["MAIN/*", "MaIn", "MASTER/topic", "DeVeLoPmEnT/*"]:
            value = deepcopy(self.example)
            value["repositories"][0]["mappings"][0] = {
                "source": "AgentFix/*" if target.endswith("*") else "AgentFix/literal",
                "destination": target,
            }
            with self.subTest(target=target), self.assertRaises(ConfigError):
                validate(value)

    def test_protected_base_namespace_uses_full_unicode_casefolding(self):
        for base, target in [("Straße", "STRASSE/*"), ("Σ", "ς/*")]:
            value = deepcopy(self.example)
            value["repositories"][0]["upstream"]["baseBranch"] = base
            value["repositories"][0]["mappings"][0]["destination"] = target
            with self.subTest(base=base), self.assertRaises(ConfigError):
                validate(value)

    def test_normalization_output_cannot_exceed_configuration_byte_limit(self):
        self.example["global"] = {"mode": "ManualApproval"}
        identity = self.example["identityProfiles"][0]
        person = {"name": "a" * 256, "email": "b" * 238 + "@example.invalid"}
        self.example["identityProfiles"] = [{
            "id": identity["id"] if index == 0 else f"padding-{index}",
            "committer": identity["committer"],
            "allowedAuthors": [person] * (170 if index == 7 else 256),
        } for index in range(8)]
        self.assertEqual(len(canonical_bytes(self.example)), 1_047_689)
        validate(self.example)
        with self.assertRaises(ConfigError):
            normalize(self.example)


class EffectivePolicySemanticTests(unittest.TestCase):
    def setUp(self):
        self.example = json.loads((ROOT / "contracts/fixtures/effective-policy-v1.json").read_text(encoding="utf-8"))

    def test_policy_identifiers_require_complete_lowercase_non_nil_uuid(self):
        for field in ["revision_id", "binding_id", "source_endpoint_revision_id",
                      "destination_endpoint_revision_id", "signing_profile_revision_id",
                      "identity_profile_revision_id", "scope_revision_ids"]:
            for identifier in ["00000000-0000-4000-8000-000000000001\n",
                               "ABCDEFAB-CDEF-4000-8000-ABCDEFABCDEF",
                               "00000000-0000-0000-0000-000000000000"]:
                value = deepcopy(self.example)
                value[field] = [identifier] if field == "scope_revision_ids" else identifier
                with self.subTest(field=field, identifier=identifier), self.assertRaises((ConfigError, ContractError)):
                    validate_effective_policy(value)

    def test_integral_floats_are_not_canonical_policy_integers(self):
        value = deepcopy(self.example)
        value["approval_expiration_seconds"] = 60.0
        with self.assertRaises(ConfigError):
            validate_effective_policy(value)
        value = deepcopy(self.example)
        value["limits"]["commitsPerPlan"] = 128.0
        with self.assertRaises(ConfigError):
            validate_effective_policy(value)

    def test_policy_names_and_string_scalars_use_the_strict_json_profile(self):
        for key, invalid in [("synthetic", "\ud800"), ("nonascii-名", True)]:
            value = deepcopy(self.example)
            value[key] = invalid
            with self.subTest(key=key), self.assertRaises(ConfigError):
                validate_effective_policy(value)


if __name__ == "__main__":
    unittest.main()
