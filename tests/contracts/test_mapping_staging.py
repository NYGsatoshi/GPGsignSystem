"""Independent SQL-layer checks; opaque fixture bytes grant no authority."""

from pathlib import Path
import sqlite3
import unittest

from test_persistence import connect, digest, ident, put


ROOT = Path(__file__).resolve().parents[2]
SQL = ROOT / "contracts/sqlite"


def apply(db, name):
    db.executescript((SQL / name).read_text(encoding="utf-8"))


def v2():
    db = connect()
    apply(db, "0001_initial.sql")
    apply(db, "0002_staging.sql")
    return db


class MappingStagingSqlTests(unittest.TestCase):
    def test_fresh_v3_keeps_controls_and_seals_history(self):
        with v2() as db:
            apply(db, "0003_mapping_staging.sql")
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (3,))
            self.assertEqual(
                db.execute("SELECT version FROM schema_migration ORDER BY version").fetchall(),
                [(1,), (2,), (3,)],
            )
            for statement in (
                "UPDATE daemon_control SET paused=0",
                "UPDATE daemon_control SET active_configuration_digest='bad'",
                "DELETE FROM schema_migration WHERE version=3",
                "INSERT INTO schema_migration VALUES(3,'gpgsignsystem.storage.v3-mapping-staging',0)",
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(statement)

    def test_nonempty_v2_is_rejected_without_implicit_migration(self):
        with v2() as db:
            put(db, "configuration_snapshot", digest=digest(1),
                contract_version=1, canonical_bytes=b"{}", created_at=0)
            with self.assertRaises(sqlite3.IntegrityError):
                apply(db, "0003_mapping_staging.sql")
            db.rollback()
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (2,))
            self.assertEqual(db.execute("SELECT count(*) FROM configuration_snapshot").fetchone(), (1,))

    def test_append_only_recipe_and_foreign_key(self):
        with v2() as db:
            apply(db, "0003_mapping_staging.sql")
            put(db, "configuration_snapshot", digest=digest(1),
                contract_version=1, canonical_bytes=b"{}", created_at=0)
            put(db, "staged_policy_resolution", id=ident(2),
                configuration_digest=digest(1), policy_digest=digest(2),
                context_bytes=b"{}", created_at=0)
            values = dict(position=1, plan_id=ident(3), policy_id=ident(2),
                          plan_digest=digest(3), plan_bytes=b"{}", candidate_bytes=b"[]", created_at=0)
            put(db, "staged_mapping_recipe", **values)
            for overrides in (
                dict(position=3, plan_id=ident(4), plan_digest=digest(4)),
                dict(position=2, plan_id=ident(3), plan_digest=digest(4)),
                dict(position=2, plan_id=ident(4), plan_digest=digest(3)),
                dict(position=2, plan_id=ident(4), plan_digest=digest(4), policy_id=ident(99)),
                dict(position=2, plan_id=ident(4), plan_digest=digest(4), plan_bytes=b"x"*1048576),
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    put(db, "staged_mapping_recipe", **(values | overrides))
            # The insertion guard must also stop REPLACE with recursive triggers off.
            db.execute("PRAGMA recursive_triggers=OFF")
            for statement in (
                "UPDATE staged_mapping_recipe SET created_at=5",
                "DELETE FROM staged_mapping_recipe",
                "INSERT OR REPLACE INTO staged_mapping_recipe SELECT * FROM staged_mapping_recipe",
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(statement)
            self.assertEqual(db.execute("SELECT count(*) FROM staged_mapping_recipe").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT count(*) FROM commit_mapping").fetchone(), (0,))


def v3():
    db = v2()
    apply(db, "0003_mapping_staging.sql")
    return db


class PinStagingSqlTests(unittest.TestCase):
    def test_fresh_v4_keeps_pause_and_seals_migration_history(self):
        with v3() as db:
            apply(db, "0004_pin_staging.sql")
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (4,))
            self.assertEqual(
                db.execute("SELECT version FROM schema_migration ORDER BY version").fetchall(),
                [(1,), (2,), (3,), (4,)],
            )
            for statement in (
                "UPDATE daemon_control SET paused=0",
                "DELETE FROM schema_migration WHERE version=4",
                "INSERT INTO schema_migration VALUES(4,'gpgsignsystem.storage.v4-pin-staging',0)",
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(statement)

    def test_nonempty_v3_is_rejected(self):
        with v3() as db:
            put(db, "configuration_snapshot", digest=digest(1),
                contract_version=1, canonical_bytes=b"{}", created_at=0)
            with self.assertRaises(sqlite3.IntegrityError):
                apply(db, "0004_pin_staging.sql")
            db.rollback()
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (3,))
            self.assertEqual(db.execute("SELECT count(*) FROM configuration_snapshot").fetchone(), (1,))
            self.assertEqual(db.execute(
                "SELECT count(*) FROM sqlite_schema WHERE name='staged_recovery_pin_set'"
            ).fetchone(), (0,))

    def test_immutable_pin_set_and_recipe_foreign_key(self):
        with v3() as db:
            apply(db, "0004_pin_staging.sql")
            put(db, "configuration_snapshot", digest=digest(1),
                contract_version=1, canonical_bytes=b"{}", created_at=0)
            put(db, "staged_policy_resolution", id=ident(2),
                configuration_digest=digest(1), policy_digest=digest(2),
                context_bytes=b"{}", created_at=0)
            put(db, "staged_mapping_recipe", position=1, plan_id=ident(3),
                policy_id=ident(2), plan_digest=digest(3), plan_bytes=b"{}",
                candidate_bytes=b"[]", created_at=0)
            row = dict(plan_id=ident(3), store_id=ident(4), pin_bytes=b"[]", created_at=0)
            with self.assertRaises(sqlite3.IntegrityError):
                put(db, "staged_recovery_pin_set", **(row | dict(plan_id=ident(99))))
            with self.assertRaises(sqlite3.IntegrityError):
                put(db, "staged_recovery_pin_set", **(row | dict(store_id="bad")))
            put(db, "staged_recovery_pin_set", **row)
            db.execute("PRAGMA recursive_triggers=OFF")
            for statement in (
                "UPDATE staged_recovery_pin_set SET created_at=1",
                "DELETE FROM staged_recovery_pin_set",
                "INSERT OR REPLACE INTO staged_recovery_pin_set SELECT * FROM staged_recovery_pin_set",
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(statement)
            self.assertEqual(db.execute("SELECT count(*) FROM staged_recovery_pin_set").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT count(*) FROM recovery_pin").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT count(*) FROM commit_mapping").fetchone(), (0,))


def v4():
    db = v3()
    apply(db, "0004_pin_staging.sql")
    return db


class EvidenceStagingSqlTests(unittest.TestCase):
    def test_fresh_v5_and_nonempty_v4_refusal(self):
        with v4() as db:
            apply(db, "0005_evidence_staging.sql")
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (5,))
            self.assertEqual(db.execute("SELECT version FROM schema_migration ORDER BY version").fetchall(),
                             [(1,), (2,), (3,), (4,), (5,)])
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM schema_migration WHERE version=5")
        with v4() as db:
            put(db, "configuration_snapshot", digest=digest(1),
                contract_version=1, canonical_bytes=b"{}", created_at=0)
            with self.assertRaises(sqlite3.IntegrityError):
                apply(db, "0005_evidence_staging.sql")
            db.rollback()
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (4,))
            self.assertEqual(db.execute("SELECT count(*) FROM configuration_snapshot").fetchone(), (1,))

    def test_immutable_aggregate_requires_pin_set(self):
        with v4() as db:
            apply(db, "0005_evidence_staging.sql")
            put(db, "configuration_snapshot", digest=digest(1),
                contract_version=1, canonical_bytes=b"{}", created_at=0)
            put(db, "staged_policy_resolution", id=ident(2),
                configuration_digest=digest(1), policy_digest=digest(2),
                context_bytes=b"{}", created_at=0)
            put(db, "staged_mapping_recipe", position=1, plan_id=ident(3),
                policy_id=ident(2), plan_digest=digest(3), plan_bytes=b"{}",
                candidate_bytes=b"[]", created_at=0)
            row = dict(plan_id=ident(3), store_id=ident(4), verification_digest=digest(4),
                       verified_at=1, profile_bytes=b"{}", verification_bytes=b"{}",
                       git_config_bytes=b"{}", gpg_config_bytes=b"{}",
                       public_keyring_bytes=b"synthetic", mapping_bytes=b"[]")
            with self.assertRaises(sqlite3.IntegrityError):
                put(db, "staged_verification_batch", **row)
            put(db, "staged_recovery_pin_set", plan_id=ident(3), store_id=ident(4),
                pin_bytes=b"[]", created_at=0)
            put(db, "staged_verification_batch", **row)
            db.execute("PRAGMA recursive_triggers=OFF")
            for statement in (
                "UPDATE staged_verification_batch SET verified_at=2",
                "DELETE FROM staged_verification_batch",
                "INSERT OR REPLACE INTO staged_verification_batch SELECT * FROM staged_verification_batch",
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(statement)
            self.assertEqual(db.execute("SELECT count(*) FROM verification_record").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT count(*) FROM commit_mapping").fetchone(), (0,))
