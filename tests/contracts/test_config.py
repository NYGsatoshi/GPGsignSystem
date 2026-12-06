"""Negative and cross-field checks for the Phase 0 local-config contract."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from config_reference import (ConfigError, load, validate, endpoint_identity,
                              normalize, validate_effective_policy)
from canonical import canonical_bytes, digest, schema_validate

ROOT = Path(__file__).resolve().parents[2]


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.example = load((ROOT / "examples/config.valid.json").read_bytes())

    def rejects(self, mutate):
        value = deepcopy(self.example)
        mutate(value)
        with self.assertRaises(ConfigError):
            validate(value)

    def test_disabled_synthetic_fixture_is_valid(self):
        validate(self.example)
        self.assertTrue(all(not repo["enabled"] for repo in self.example["repositories"]))

    def test_unknown_field_and_relaxed_hard_denial_fail(self):
        self.rejects(lambda x: x["global"].update({"typo": True}))
        self.rejects(lambda x: x["global"].update({"security": {"requireTreeEquality": False}}))

    def test_duplicate_keys_and_yaml_extensions_fail_before_schema(self):
        inputs = [(b'{"version":1,"version":1}', "json"),
                  (b'version: 1\nversion: 1\n', "yaml"),
                  (b'a: &v [1]\nb: *v\n', "yaml"),
                  (b'a: !!str 1\n', "yaml"),
                  (b'a: 1\n<<: {a: 2}\n', "yaml")]
        for raw, kind in inputs:
            with self.subTest(raw=raw), self.assertRaises(ConfigError):
                load(raw, kind)

    def test_yaml_boolean_resolution_is_explicit(self):
        self.assertEqual(load(b'a: on\nb: true\nc: false\n', 'yaml'),
                         {"a": "on", "b": True, "c": False})

    def test_bom_float_unicode_and_size_rejected(self):
        for raw in [b'\xef\xbb\xbf{}', b'{"x":1.0}', b'{"x":NaN}', b'{"x":-0}',
                    b'{"x":"\\ud800"}', b' ' * (1_048_576 + 1)]:
            with self.subTest(size=len(raw)), self.assertRaises(ConfigError):
                load(raw)

    def test_depth_boundary_counts_root_as_one(self):
        for kind in ['json', 'yaml']:
            with self.subTest(kind=kind):
                load(b'[' * 31 + b'null' + b']' * 31, kind)
                with self.assertRaises(ConfigError):
                    load(b'[' * 32 + b'null' + b']' * 32, kind)

    def test_missing_profile_and_duplicate_alias_fail(self):
        self.rejects(lambda x: x["repositories"][0].update({"signingProfile": "missing"}))
        self.rejects(lambda x: x["identityProfiles"].append(deepcopy(x["identityProfiles"][0])))

    def test_unimplemented_provider_and_features_fail(self):
        self.rejects(lambda x: x["signingProfiles"][0].update({"provider": "ssh"}))
        self.rejects(lambda x: x["repositories"][0]["policy"].update({"dco": "ExternalPolicy"}))
        self.rejects(lambda x: x["repositories"][0]["policy"].update({"historyRewrite": "AllowControlledRewrite"}))

    def test_budget_ceiling_inheritance_and_consistency(self):
        self.rejects(lambda x: x["global"]["limits"].update({"commitsPerPlan": 257}))
        self.rejects(lambda x: x["repositories"][0].update({"limits": {"commitsPerPlan": 129}}))
        self.rejects(lambda x: x["global"]["limits"].update({"cacheBytesPerRepository": 100_000_000_000}))

    def test_retry_and_expiry_ranges(self):
        self.rejects(lambda x: x["global"].update({"retryInitialDelay": "10m", "retryMaximumDelay": "5m"}))
        self.rejects(lambda x: x["global"].update({"approvalExpiration": "8d"}))
        self.rejects(lambda x: x["global"].update({"pollingInterval": "1s"}))

    def test_endpoint_credentials_and_helper_schemes_rejected(self):
        for locator in ['https://user:secret@example.invalid/p.git',
                        'https://token@example.invalid/p.git', 'ext::anything',
                        'git://example.invalid/p.git', 'https://example.invalid/a/../b',
                        'ssh://git@example.invalid/p.git?command=x',
                        'https://example.invalid/p.git?',
                        'https://example.invalid/p.git#',
                        'https://example.invalid/a/%2e%2e/b',
                        'https://example.invalid/a/%252e%252e/b',
                        'https://example.invalid/a\\b', 'https://[bad/p.git']:
            with self.subTest(locator=locator), self.assertRaises(ConfigError):
                endpoint_identity(locator)
        self.assertEqual(endpoint_identity('ssh://git@EXAMPLE.invalid:22/p.git'),
                         'ssh://git@example.invalid/p.git')
        self.assertNotEqual(endpoint_identity('/Repo/project.git'), endpoint_identity('/repo/project.git'))

    def test_protected_ref_capture_and_bad_ref_rejected(self):
        for target in ['main', 'main/*', 'refs/heads/development', 'fix/**', 'fix/../*', 'fix/*/x']:
            with self.subTest(target=target):
                self.rejects(lambda x: x['repositories'][0]['mappings'][0].update({'destination': target}))

    def test_case_collisions_and_overlapping_overrides_rejected(self):
        self.rejects(lambda x: x['repositories'][0]['mappings'].append({'source': 'other/*', 'destination': 'FIX/*'}))
        self.rejects(lambda x: x['repositories'][0]['overrides'].append({'branch': 'AgentSecurity/a*', 'mode': 'Automatic'}))
        self.rejects(lambda x: x['repositories'][0]['mappings'].append({'source': 'literal', 'destination': 'fix'}))

    def test_cycle_between_two_repositories_rejected(self):
        second = deepcopy(self.example['repositories'][0])
        second.update({'id': 'second', 'source': {'url': 'https://example.invalid/developer/project.git'},
                       'destination': {'url': 'https://example.invalid/agent/project.git'},
                       'mappings': [{'source': 'fix/*', 'destination': 'AgentFix/*'}]})
        self.example['repositories'].append(second)
        with self.assertRaises(ConfigError):
            validate(self.example)

    def test_yaml_and_json_same_semantics(self):
        import yaml
        yaml_value = load(yaml.safe_dump(self.example, sort_keys=False).encode(), 'yaml')
        validate(yaml_value)
        self.assertEqual(yaml_value, self.example)

    def test_unconfigured_template_is_not_deployable(self):
        with self.assertRaises(ConfigError):
            validate(load((ROOT / 'examples/config.yaml').read_bytes(), 'yaml'))

    def test_normalization_is_idempotent_and_duration_equivalent(self):
        first = normalize(self.example)
        other = deepcopy(self.example)
        other['global']['approvalExpiration'] = '86400s'
        self.assertEqual(first, normalize(first))
        self.assertEqual(digest(first, 'configuration'), digest(normalize(other), 'configuration'))
        self.assertEqual(first['repositories'][0]['mappings'][0]['source'], 'refs/heads/AgentFix/*')

    def test_effective_policy_golden_bytes_and_plan_reference(self):
        policy = load((ROOT / 'contracts/fixtures/effective-policy-v1.json').read_bytes())
        validate_effective_policy(policy)
        self.assertEqual(canonical_bytes(policy), (ROOT / 'contracts/fixtures/effective-policy-v1.canonical.json').read_bytes())
        expected = (ROOT / 'contracts/fixtures/effective-policy-v1.digest.txt').read_text().strip()
        self.assertEqual(digest(policy, 'effective-policy'), expected)
        for name in ['plan-v1.json', 'plan-prefix-v1.json', 'plan-new-destination-v1.json']:
            plan = load((ROOT / 'contracts/fixtures' / name).read_bytes())
            self.assertEqual(plan['policy']['digest'], expected)
            self.assertEqual(plan['policy']['revision_id'], policy['revision_id'])

    def test_effective_modes_cannot_relax_disabled_gates(self):
        original = load((ROOT / 'contracts/fixtures/effective-policy-v1.json').read_bytes())
        for mode, sign, publish in [('SignOnly', 'manual', 'automatic'),
                                    ('Disabled', 'manual', 'disabled'),
                                    ('MonitorOnly', 'automatic', 'disabled'),
                                    ('FullyManual', 'automatic', 'manual')]:
            policy = deepcopy(original)
            policy.update(mode=mode, signing_gate=sign, publication_gate=publish)
            with self.subTest(mode=mode), self.assertRaises(ConfigError):
                validate_effective_policy(policy)

    def test_automatic_gate_requires_registered_policy_authority(self):
        policy = load((ROOT / 'contracts/fixtures/effective-policy-v1.json').read_bytes())
        policy.update(mode='Automatic', signing_gate='automatic', publication_gate='automatic')
        with self.assertRaises(ConfigError):
            validate_effective_policy(policy)
        policy['automatic_scope_authorized'] = True
        validate_effective_policy(policy)
        policy['enrolled'] = False
        with self.assertRaises(ConfigError):
            validate_effective_policy(policy)


if __name__ == '__main__':
    unittest.main()
