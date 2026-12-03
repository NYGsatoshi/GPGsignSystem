"""Disposable SQLite reference tests for a draft component, not migration or runtime admission."""
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from canonical import canonical_bytes, digest, parse_strict
from config_reference import normalize

ROOT = Path(__file__).resolve().parents[2]
SQL = ROOT / "contracts/sqlite/drafts/configuration_snapshot.sql"
FIXTURE = ROOT / "crates/gpgsign-config/tests/fixtures/policy-resolution-config-v1.json"


def checked_record(data, expected):
    if not 0 < len(data) <= 1048576:
        raise ValueError("configuration record size")
    document = normalize(parse_strict(data))
    if canonical_bytes(document) != data or digest(document, "configuration") != expected:
        raise ValueError("configuration record mismatch")
    return document


class ConfigurationSnapshotDraftTests(unittest.TestCase):
    def setUp(self):
        self.config = normalize(json.loads(FIXTURE.read_text(encoding="utf-8")))
        self.data = canonical_bytes(self.config)
        self.key = digest(self.config, "configuration")
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.executescript(SQL.read_text(encoding="utf-8"))
        self.insert(self.key, self.data)

    def insert(self, key, data, version=1, created_at=0):
        self.db.execute("INSERT INTO configuration_snapshot VALUES (?,?,?,?)",
                        (key, version, data, created_at))

    def test_record_uses_existing_configuration_domain_and_normalized_bytes(self):
        row = self.db.execute("SELECT digest, canonical_bytes FROM configuration_snapshot").fetchone()
        self.assertEqual(checked_record(row[1], row[0]), self.config)
        self.assertEqual(self.db.execute("PRAGMA user_version").fetchone()[0], 0)

    def test_reject_noncanonical_and_wrong_digest(self):
        original = json.loads(FIXTURE.read_text(encoding="utf-8"))
        for data, expected in [
            (self.data + b" ", self.key),
            (canonical_bytes(original), digest(original, "configuration")),
            (self.data, "sha256:" + "f" * 64),
            (b"", self.key),
            (b" " * 1048577, self.key),
        ]:
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                checked_record(data, expected)

    def test_duplicate_insert_and_replace_never_modify_row(self):
        self.db.commit()
        for recursive in (0, 1):
            self.db.execute(f"PRAGMA recursive_triggers={recursive}")
            for clause in ("INSERT", "INSERT OR IGNORE", "INSERT OR REPLACE"):
                with self.subTest(recursive=recursive, clause=clause):
                    with self.assertRaises(sqlite3.IntegrityError):
                        self.db.execute(f"{clause} INTO configuration_snapshot VALUES (?,?,?,?)",
                                        (self.key, 1, b"changed", 9))
                    self.assertEqual(self.db.execute("SELECT canonical_bytes, created_at FROM configuration_snapshot").fetchone(),
                                     (self.data, 0))

    def test_update_and_delete_rejected(self):
        for statement in (
            "UPDATE configuration_snapshot SET created_at=1",
            "UPDATE configuration_snapshot SET canonical_bytes=x'01'",
            "DELETE FROM configuration_snapshot",
        ):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(statement)

    def test_sql_shape_checks_without_claiming_semantic_validation(self):
        key = "sha256:" + "a" * 64
        for args in (
            ("sha256:" + "A" * 64, self.data, 1, 0),
            (key + "\0extra", self.data, 1, 0),
            (key, b"", 1, 0),
            (key, b"x" * 1048577, 1, 0),
            (key, "not a blob", 1, 0),
            (key, self.data, 2, 0),
            (key, self.data, 1, -1),
            (key, self.data, 1, 9007199254740992),
        ):
            with self.subTest(key=args[0], version=args[2], created=args[3]):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.insert(*args)
        # SQL alone cannot prove digest/content consistency.
        self.insert(key, b"not JSON")
        with self.assertRaises(ValueError):
            checked_record(b"not JSON", key)

    def test_file_reopen_and_transaction_rollback(self):
        changed = deepcopy(self.config)
        changed["global"]["pollingInterval"] = "31s"
        changed = normalize(changed)
        new_data = canonical_bytes(changed)
        new_key = digest(changed, "configuration")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "disposable.sqlite3"
            connection = sqlite3.connect(path)
            try:
                connection.executescript(SQL.read_text(encoding="utf-8"))
                connection.execute("INSERT INTO configuration_snapshot VALUES (?,?,?,?)",
                                   (self.key, 1, self.data, 0))
                connection.commit()
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("INSERT INTO configuration_snapshot VALUES (?,?,?,?)",
                                   (new_key, 1, new_data, 1))
                connection.rollback()
            finally:
                connection.close()
            connection = sqlite3.connect(path)
            try:
                rows = connection.execute("SELECT digest, canonical_bytes FROM configuration_snapshot").fetchall()
                self.assertEqual(rows, [(self.key, self.data)])
                self.assertEqual(checked_record(rows[0][1], rows[0][0]), self.config)
                connection.execute("INSERT INTO configuration_snapshot VALUES (?,?,?,?)",
                                   (new_key, 1, new_data, 1))
                connection.commit()
                self.assertEqual(connection.execute("SELECT count(*) FROM configuration_snapshot").fetchone()[0], 2)
            finally:
                connection.close()
