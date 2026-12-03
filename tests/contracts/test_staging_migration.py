"""Independent structural checks of the fresh-only staging migration."""
from pathlib import Path
import sqlite3
import unittest

ROOT = Path(__file__).resolve().parents[2]
V1 = (ROOT / "contracts/sqlite/0001_initial.sql").read_text(encoding="utf-8")
V2 = (ROOT / "contracts/sqlite/0002_staging.sql").read_text(encoding="utf-8")


def identifier(number):
    return f"00000000-0000-4000-8000-{number:012x}"


class StagingMigrationTests(unittest.TestCase):
    def fresh(self, migrate=True):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(V1)
        if migrate:
            db.executescript(V2)
        return db

    def test_migration_preserves_v1_marker_and_seals_metadata(self):
        db = self.fresh(False)
        original = db.execute("SELECT * FROM schema_migration").fetchone()
        db.executescript(V2)
        self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (2,))
        self.assertEqual(db.execute("SELECT * FROM schema_migration WHERE version=1").fetchone(), original)
        self.assertEqual(db.execute("SELECT version,contract_name FROM schema_migration ORDER BY version").fetchall(),
                         [(1, "gpgsignsystem.storage.v1"), (2, "gpgsignsystem.storage.v2-staging")])
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT OR REPLACE INTO schema_migration VALUES(1,'gpgsignsystem.storage.v1',0)")
        self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))

    def test_nonfresh_input_rolls_back_without_version_or_schema_change(self):
        db = self.fresh(False)
        db.execute("UPDATE daemon_control SET state_revision=1")
        db.commit()
        original = db.execute("SELECT * FROM sqlite_schema ORDER BY name").fetchall()
        with self.assertRaises(sqlite3.IntegrityError):
            db.executescript(V2)
        db.rollback()
        self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (1,))
        self.assertEqual(db.execute("SELECT * FROM sqlite_schema ORDER BY name").fetchall(), original)
        self.assertEqual(db.execute("SELECT state_revision FROM daemon_control").fetchone(), (1,))

    def test_sql_control_guard_blocks_activation_even_with_valid_digest_shape(self):
        db = self.fresh()
        for paused in (0, 1):
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE daemon_control SET state_revision=1,paused=?,active_configuration_digest=?",
                           (paused, "sha256:" + "a" * 64))
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT OR REPLACE INTO daemon_control VALUES(1,1,1,NULL)")
        db.execute("UPDATE daemon_control SET state_revision=1")
        self.assertEqual(db.execute("SELECT state_revision,paused,active_configuration_digest FROM daemon_control").fetchone(),
                         (1, 1, None))

    def test_typed_catalog_links_and_duplicate_replacement(self):
        db = self.fresh()
        configuration = "sha256:" + "a" * 64
        policy = identifier(1)
        rev = identifier(2)
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT INTO staged_policy_resolution VALUES(?,?,?,?,0)", (policy, configuration, configuration, b"{}"))
        db.execute("INSERT INTO configuration_snapshot VALUES(?,1,?,0)", (configuration, b"{}"))
        db.execute("INSERT INTO staged_policy_resolution VALUES(?,?,?,?,0)", (policy, configuration, configuration, b"{}"))
        db.execute("INSERT INTO staged_revision_identity VALUES(?,?,?)", (rev, "global", "singleton"))
        for role, kind, owner in [
            ("global", "global", "wrong-owner"),
            ("signing_profile", "signing_profile", "singleton"),
            ("source_endpoint", "global", "singleton"),
        ]:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("INSERT INTO staged_revision_link VALUES(?,?,?,?,?)", (policy, role, rev, kind, owner))
        db.execute("INSERT INTO staged_revision_link VALUES(?,?,?,?,?)", (policy, "global", rev, "global", "singleton"))
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT OR REPLACE INTO staged_revision_identity VALUES(?,?,?)", (rev, "repository", "another"))
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("DELETE FROM staged_revision_link")
        self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
        # These synthetic SQL bytes are not semantically valid policy data.
        # Rust reopen must reject them. SQL structure alone grants no authority.
