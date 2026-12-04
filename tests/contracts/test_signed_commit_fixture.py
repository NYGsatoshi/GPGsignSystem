"""Independent byte and digest checks for the synthetic real-Git fixture."""

import base64
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "crates/gpgsign-git/tests/fixtures/openpgp-git-commit-v1.json"


def decode(record, key):
    return base64.b64decode(record[key], validate=True)


def sha256(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def oid(kind, data):
    return hashlib.sha1(kind.encode("ascii") + b" " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


class SignedCommitFixtureTests(unittest.TestCase):
    def test_exact_objects_and_independent_signature_extraction(self):
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual(oid("tree", b""), fixture["tree_oid"])
        self.assertEqual(oid("commit", decode(fixture, "parent_b64")), fixture["parent_oid"])
        self.assertEqual(sha256(decode(fixture, "public_export_b64")), fixture["public_export_sha256"])
        self.assertEqual(len(fixture["cases"]), 3)
        for case in fixture["cases"]:
            with self.subTest(case=case["name"]):
                unsigned = decode(case, "unsigned_b64")
                signed = decode(case, "signed_b64")
                self.assertEqual(oid("commit", unsigned), case["unsigned_oid"])
                self.assertEqual(oid("commit", signed), case["signed_oid"])
                header, message = signed.split(b"\n\n", 1)
                ordinary, folded = header.split(b"\ngpgsig ", 1)
                self.assertEqual(ordinary + b"\n\n" + message, unsigned)
                lines = folded.split(b"\n")
                self.assertTrue(all(line.startswith(b" ") for line in lines[1:]))
                armor = [lines[0]] + [line[1:] for line in lines[1:]]
                self.assertEqual(armor[0], b"-----BEGIN PGP SIGNATURE-----")
                self.assertEqual(armor[-1], b"-----END PGP SIGNATURE-----")
                binary = base64.b64decode(
                    b"".join(line for line in armor[armor.index(b"") + 1:-1] if not line.startswith(b"=")),
                    validate=True,
                )
                self.assertEqual(sha256(unsigned), case["payload_sha256"])
                self.assertEqual(sha256(binary), case["signature_sha256"])

    def test_fixture_message_boundaries_are_distinct(self):
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        messages = {
            case["name"]: decode(case, "unsigned_b64").split(b"\n\n", 1)[1]
            for case in fixture["cases"]
        }
        self.assertFalse(messages["no-final-lf"].endswith(b"\n"))
        self.assertIn(b"\r\n", messages["crlf-and-message-header"])
        self.assertIn(b"\ngpgsig ", messages["crlf-and-message-header"])
        self.assertTrue(messages["multiple-final-lf"].endswith(b"\n\n"))
