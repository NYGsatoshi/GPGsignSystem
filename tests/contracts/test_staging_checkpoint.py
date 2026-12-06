"""Independent staging checkpoint v1 vectors, using the Python contract oracle."""
import hashlib
import json
from pathlib import Path
import unittest

from canonical import canonical_bytes, digest
from config_reference import normalize
from policy_resolution_reference import resolve

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "crates/gpgsign-config/tests/fixtures"
PREFIX = b"GPGsignSystem\0staging-checkpoint\0v1\0"


def checkpoint(manifest):
    return "sha256:" + hashlib.sha256(PREFIX + canonical_bytes(manifest)).hexdigest()


class StagingCheckpointTests(unittest.TestCase):
    def test_empty_catalog_vector(self):
        self.assertEqual(checkpoint({
            "contract_version": 1,
            "configuration_records": [],
            "resolution_records": [],
        }), "sha256:8c1c5effa188090e811b1a4bab31fb054708a7192aad74a71b60940f3b92d9bc")

    def test_populated_catalog_vector(self):
        configuration = json.loads((FIXTURES / "policy-resolution-config-v1.json").read_text(encoding="utf-8"))
        context = json.loads((FIXTURES / "policy-resolution-context-v1.json").read_text(encoding="utf-8"))
        config_digest = digest(normalize(configuration), "configuration")
        self.assertEqual(context["configuration_digest"], config_digest)
        policy_digest = digest(resolve(configuration, context), "effective-policy")
        context_digest = "sha256:" + hashlib.sha256(canonical_bytes(context)).hexdigest()
        self.assertEqual(checkpoint({
            "contract_version": 1,
            "configuration_records": [[config_digest, 1]],
            "resolution_records": [[context["policy_revision_id"], config_digest, policy_digest, context_digest, 2]],
        }), "sha256:d57fc4fd932cf2e749773f8ecfebe98755452d698dc92706a9b435b94895d47d")
