"""Executable checks of the Phase 0 SQLite contract, not daemon acceptance.

Opaque fixture blobs deliberately exercise the storage layer only. The future
daemon must reject them as plans: these tests do not validate JSON, signatures,
human approvals, OS identities, Git publication or power-loss durability.
"""

from pathlib import Path
import sqlite3
import tempfile
import unittest
import uuid

from canonical import digest as contract_digest


ROOT = Path(__file__).resolve().parents[2]
DDL = (ROOT / "contracts/sqlite/0001_initial.sql").read_text(encoding="utf-8")
NOW = 1_796_256_000
ZERO_HASH = "sha256:" + "0" * 64


def ident(value):
    return str(uuid.UUID(int=value))


def digest(value):
    return "sha256:" + format(value, "064x")


def oid(value):
    return format(value, "040x")


def put(db, table, **values):
    # Identifiers in this test helper are fixed test source, never repository input.
    columns = ",".join(values)
    placeholders = ",".join("?" for _ in values)
    db.execute(f"INSERT INTO {table}({columns}) VALUES({placeholders})", tuple(values.values()))


def connect(path=":memory:"):
    db = sqlite3.connect(path, isolation_level=None, timeout=0.05)
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA recursive_triggers=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    return db


class PersistenceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sqlite3.sqlite_version_info < (3, 37, 0):
            raise RuntimeError("SQLite 3.37.0 or newer required for STRICT schema tests")

    def setUp(self):
        self.db = connect()
        self.db.executescript(DDL)
        self.db.execute("UPDATE daemon_control SET state_revision=1,paused=0,active_configuration_digest=? WHERE singleton_id=1", (digest(400),))
        put(self.db, "repository", id=ident(1), display_name="Contract fixture", enabled=1)
        for number, identity in [(2, "https://source.invalid/project.git"),
                                 (3, "https://destination.invalid/project.git")]:
            put(self.db, "remote_endpoint", id=ident(number), repository_id=ident(1),
                canonical_identity=identity, transport="https", created_at=NOW)
        put(self.db, "policy_revision", id=ident(4), digest=digest(4),
            canonical_bytes=b'{"sql_fixture":true}', created_at=NOW)
        self.binding(5)
        self.epoch(6, 5)
        self.plan(7, 5, 6)

    def tearDown(self):
        self.db.close()

    def binding(self, number, destination="refs/heads/signed/topic", **overrides):
        values = dict(id=ident(number), source_endpoint_id=ident(2),
                      source_ref="refs/heads/agent/topic", destination_endpoint_id=ident(3),
                      destination_ref=destination, enrollment="enrolled")
        values.update(overrides)
        put(self.db, "branch_binding", **values)

    def epoch(self, number, binding, **overrides):
        values = dict(id=ident(number), binding_id=ident(binding), ordinal=1,
                      object_algorithm="sha1", base_oid=oid(1), source_anchor_oid=oid(1),
                      destination_anchor_oid=oid(1))
        values.update(overrides)
        put(self.db, "history_epoch", **values)

    def plan(self, number, binding, epoch, **overrides):
        values = dict(id=ident(number), binding_id=ident(binding), history_epoch_id=ident(epoch),
                      policy_revision_id=ident(4), digest=digest(number), digest_version=1,
                      canonical_bytes=b'{"sql_fixture":true}', object_algorithm="sha1",
                      observed_source_head_oid=oid(10), selected_source_head_oid=oid(9),
                      expected_destination_kind="absent", created_at=NOW, expires_at=NOW+3600)
        values.update(overrides)
        put(self.db, "signing_plan", **values)

    def publication(self, number=8, plan=7):
        put(self.db, "verification_record", digest=digest(1000+number), signing_plan_id=ident(plan),
            canonical_bytes=b'{"sql_fixture":true}', object_algorithm="sha1", signed_head_oid=oid(20), verified_at=NOW+10)
        put(self.db, "publication_plan", id=ident(number), signing_plan_id=ident(plan),
            digest=digest(number), digest_version=1, canonical_bytes=b'{"sql_fixture":true}',
            object_algorithm="sha1", signed_head_oid=oid(20), verification_digest=digest(1000+number),
            created_at=NOW+20, expires_at=NOW+3500)

    def approval(self, number=9, plan=7, gate="sign_and_publish", publication=None, **overrides):
        values = dict(id=ident(number), signing_plan_id=ident(plan),
                      gate=gate, actor_kind="human", actor_id="fixture-owner",
                      decision="approved", subject_digest=digest(publication or plan),
                      evidence_bytes=b'{"sql_fixture":true}', created_at=NOW+30,
                      expires_at=NOW+3000)
        if publication is not None:
            values["publication_plan_id"] = ident(publication)
        values.update(overrides)
        put(self.db, "approval_record", **values)

    def move(self, state, job=10, plan=None, expected=None):
        version = self.db.execute("SELECT row_version FROM signing_job WHERE id=?", (ident(job),)).fetchone()[0]
        params = [state, NOW+50, ident(job), version if expected is None else expected]
        extra = ""
        if plan is not None:
            extra = ",signing_plan_id=?"
            params.insert(2, ident(plan))
        return self.db.execute(
            "UPDATE signing_job SET state=?,updated_at=?,row_version=row_version+1" + extra +
            " WHERE id=? AND row_version=?", params).rowcount

    def job(self, number=10, plan=7, binding=5, publish=False):
        put(self.db, "signing_job", id=ident(number), binding_id=ident(binding),
            state="Discovered", created_at=NOW, updated_at=NOW)
        for state in ["Fetched", "Analyzed"]:
            self.move(state, number)
        self.move("AwaitingSigningApproval", number, plan)
        for state in ["Approved", "Signing"]:
            self.move(state, number)
        if publish:
            for state in ["Verifying", "AwaitingPublicationApproval", "Publishing"]:
                self.move(state, number)

    def intent(self, number=11, kind="sign", approval=9, plan=7, job=10, publication=None, **overrides):
        values = dict(id=ident(number), job_id=ident(job), signing_plan_id=ident(plan),
                      authorization_id=ident(approval), kind=kind, step_index=0,
                      attempt=1, request_digest=digest(number), canonical_request=b'{"sql_fixture":true}', created_at=NOW+60)
        if publication is not None:
            values["publication_plan_id"] = ident(publication)
        values.update(overrides)
        put(self.db, "operation_intent", **values)

    def test_schema_is_strict_and_foreign_keys_are_enabled(self):
        self.assertEqual(self.db.execute("PRAGMA user_version").fetchone()[0], 1)
        self.assertEqual(self.db.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        with self.assertRaises(sqlite3.IntegrityError):
            put(self.db, "repository", id=ident(20), display_name="Invalid type", enabled="not-an-integer")
        with self.assertRaises(sqlite3.IntegrityError):
            self.plan(21, 5, 999)
        self.assertEqual(self.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_duplicate_destination_and_endpoint_alias_block(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.binding(20, enrollment="pending")
        with self.assertRaises(sqlite3.IntegrityError):
            put(self.db, "remote_endpoint", id=ident(21), repository_id=ident(1),
                canonical_identity="https://destination.invalid/project.git", transport="https", created_at=NOW)
        self.db.execute("UPDATE branch_binding SET enrollment='retired',retired_at=? WHERE id=?", (NOW+100, ident(5)))
        self.binding(20)

    def test_route_and_epoch_anchors_are_immutable(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE branch_binding SET destination_ref='refs/heads/main' WHERE id=?", (ident(5),))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE history_epoch SET base_oid=? WHERE id=?", (oid(42), ident(6)))

    def test_plan_epoch_binding_and_oid_contract(self):
        self.binding(20, "refs/heads/signed/other")
        self.epoch(21, 20)
        with self.assertRaises(sqlite3.IntegrityError):
            self.plan(22, 5, 21)
        with self.assertRaises(sqlite3.IntegrityError):
            self.plan(23, 5, 6, object_algorithm="sha256")
        with self.assertRaises(sqlite3.IntegrityError):
            self.plan(24, 5, 6, selected_source_head_oid="g" * 40)
        with self.assertRaises(sqlite3.IntegrityError):
            self.plan(25, 5, 6, expected_destination_kind="present")
        with self.assertRaises(sqlite3.IntegrityError):
            self.plan(26, 5, 6, expected_destination_oid=oid(1))

    def test_plan_cannot_mutate_delete_or_replace(self):
        for statement in ["UPDATE signing_plan SET canonical_bytes=x'00' WHERE id=?",
                          "DELETE FROM signing_plan WHERE id=?"]:
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(statement, (ident(7),))
        row = self.db.execute("SELECT * FROM signing_plan WHERE id=?", (ident(7),)).fetchone()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT OR REPLACE INTO signing_plan VALUES(" + ",".join("?" for _ in row) + ")", row)

    def test_approval_is_bound_to_exact_plan_and_window(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.approval(subject_digest=digest(999))
        with self.assertRaises(sqlite3.IntegrityError):
            self.approval(expires_at=NOW+4000)
        self.approval()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE approval_record SET actor_kind='policy' WHERE id=?", (ident(9),))

    def test_publication_approval_cannot_cross_signing_plans(self):
        self.plan(20, 5, 6)
        self.publication(8, 20)
        with self.assertRaises(sqlite3.IntegrityError):
            self.approval(gate="publish", publication=8)

    def test_publication_requires_evidence_for_the_same_plan_and_head(self):
        self.publication()
        values = dict(id=ident(21), signing_plan_id=ident(7), digest=digest(21),
                      digest_version=1, canonical_bytes=b'{}', object_algorithm="sha1",
                      signed_head_oid=oid(999), verification_digest=digest(1008),
                      created_at=NOW+20, expires_at=NOW+3500)
        with self.assertRaises(sqlite3.IntegrityError):
            put(self.db, "publication_plan", **values)
        self.plan(20, 5, 6)
        values.update(signing_plan_id=ident(20), signed_head_oid=oid(20))
        with self.assertRaises(sqlite3.IntegrityError):
            put(self.db, "publication_plan", **values)

    def test_ipc_mutation_receipt_is_scoped_and_immutable(self):
        values = dict(actor_id="fixture-owner", operation_id=ident(100), method="approval.approve",
                      expected_state_revision=4, request_digest=digest(101),
                      canonical_response=b'{"accepted":true}', created_at=NOW)
        put(self.db, "ipc_mutation_request", **values)
        with self.assertRaises(sqlite3.IntegrityError):
            put(self.db, "ipc_mutation_request", **(values | dict(request_digest=digest(102))))
        receipt = self.db.execute(
            "SELECT request_digest,canonical_response FROM ipc_mutation_request WHERE actor_id=? AND operation_id=?",
            ("fixture-owner", ident(100))).fetchone()
        self.assertEqual(receipt, (digest(101), b'{"accepted":true}'))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE ipc_mutation_request SET request_digest=?", (digest(102),))
        put(self.db, "ipc_mutation_request", **(values | dict(actor_id="second-fixture-owner")))

    def test_revoked_or_expired_authorization_prevents_new_intent(self):
        self.approval()
        self.job()
        with self.assertRaises(sqlite3.IntegrityError):
            self.intent(created_at=NOW+3000)
        put(self.db, "approval_revocation", approval_id=ident(9), actor_id="fixture-owner",
            reason_code="USER_REVOKED", revoked_at=NOW+40)
        with self.assertRaises(sqlite3.IntegrityError):
            self.intent()

    def test_revoked_plan_prevents_new_intent(self):
        self.approval()
        self.job()
        put(self.db, "plan_revocation", signing_plan_id=ident(7), actor_id="fixture-owner",
            reason_code="POLICY_CHANGED", revoked_at=NOW+40)
        with self.assertRaises(sqlite3.IntegrityError):
            self.intent()

    def test_global_pause_and_stale_control_revision_block_new_effect(self):
        self.approval()
        self.job()
        self.db.execute("UPDATE daemon_control SET paused=1,state_revision=state_revision+1 WHERE singleton_id=1 AND state_revision=1")
        with self.assertRaises(sqlite3.IntegrityError):
            self.intent()
        changed = self.db.execute("UPDATE daemon_control SET paused=0,state_revision=state_revision+1 WHERE singleton_id=1 AND state_revision=1").rowcount
        self.assertEqual(changed, 0)
        self.assertEqual(self.db.execute("SELECT paused FROM daemon_control").fetchone()[0], 1)

    def test_sign_only_approval_does_not_authorize_publication(self):
        self.publication()
        self.approval(gate="sign")
        self.job(publish=True)
        with self.assertRaises(sqlite3.IntegrityError):
            self.intent(kind="publish", publication=8)

    def test_unresolved_effect_prevents_retry_or_terminal_state(self):
        self.approval()
        self.job()
        self.intent()
        with self.assertRaises(sqlite3.IntegrityError):
            self.intent(12, attempt=2)
        with self.assertRaises(sqlite3.IntegrityError):
            self.move("Cancelled")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE operation_intent SET completed_at=? WHERE id=?", (NOW+70, ident(11)))
        self.move("Reconciling")

    def test_conclusive_non_application_can_enable_reauthorized_retry(self):
        self.approval()
        self.job()
        self.intent()
        put(self.db, "operation_result", intent_id=ident(11), outcome="not_applied",
            evidence_bytes=b'{"sql_fixture":"not_dispatched"}', finished_at=NOW+70)
        self.db.execute("UPDATE operation_intent SET completed_at=? WHERE id=?", (NOW+70, ident(11)))
        self.intent(12, attempt=2, created_at=NOW+80)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE operation_intent SET completed_at=NULL WHERE id=?", (ident(11),))

    def test_operation_digest_golden_vector_distinguishes_retry_attempts(self):
        request = dict(contract_version=1, intent_id=ident(11), job_id=ident(10),
                       signing_plan_digest=digest(7), kind="sign", step_index=0,
                       attempt=1, authorization_id=ident(9), publication_digest=None,
                       transform_digest=digest(2007), created_at=NOW+60)
        expected = "sha256:d6efb4a9565f424bdd84e437673830d2433a8a9563ed97cacf3ea7b5b24e5b39"
        self.assertEqual(contract_digest(request, "operation-intent"), expected)
        self.assertNotEqual(contract_digest(request | dict(attempt=2), "operation-intent"), expected)
        self.assertNotEqual(contract_digest(request | dict(authorization_id=ident(99)), "operation-intent"), expected)
        self.assertNotEqual(contract_digest(request, "ipc-request"), expected)

    def test_provisional_sign_result_is_retained_before_aggregate_mapping(self):
        self.approval()
        self.job()
        self.intent()
        put(self.db, "operation_result", intent_id=ident(11), outcome="signed",
            object_algorithm="sha1", result_oid=oid(20), evidence_bytes=b'{}', finished_at=NOW+70)
        put(self.db, "recovery_pin",
            ref="refs/gpgsignsystem/recovery/" + ident(7) + "/signed/" + oid(20),
            signing_plan_id=ident(7), intent_id=ident(11), object_algorithm="sha1",
            object_oid=oid(20), created_at=NOW+70)
        self.db.execute("UPDATE operation_intent SET completed_at=? WHERE id=?", (NOW+70, ident(11)))
        mapping = dict(id=ident(30), history_epoch_id=ident(6), signing_plan_id=ident(7),
                       object_algorithm="sha1", source_oid=oid(9), signed_oid=oid(20),
                       tree_oid=oid(5), mapped_parent_oid=oid(1), transform_digest=digest(2007),
                       verification_digest=digest(1008), signer_fingerprint="A" * 40,
                       verified_at=NOW+100)
        with self.assertRaises(sqlite3.IntegrityError):
            put(self.db, "commit_mapping", **mapping)
        self.assertEqual(self.db.execute("SELECT result_oid FROM operation_result WHERE intent_id=?", (ident(11),)).fetchone()[0], oid(20))
        self.assertEqual(self.db.execute("SELECT count(*) FROM recovery_pin WHERE released_at IS NULL").fetchone()[0], 1)
        self.move("Verifying")
        self.db.execute("BEGIN IMMEDIATE")
        put(self.db, "verification_record", digest=digest(1008), signing_plan_id=ident(7),
            canonical_bytes=b'{"sql_fixture":true}', object_algorithm="sha1", signed_head_oid=oid(20),
            verified_at=NOW+100)
        put(self.db, "commit_mapping", **mapping)
        self.db.execute("COMMIT")
        self.assertEqual(self.db.execute("SELECT signed_oid FROM commit_mapping WHERE id=?", (ident(30),)).fetchone()[0], oid(20))

    def test_publication_claim_survives_uncertainty_and_checks_result_oid(self):
        self.publication()
        self.approval()
        self.job(publish=True)
        self.intent(kind="publish", publication=8)
        put(self.db, "destination_claim", endpoint_id=ident(3), ref="refs/heads/signed/topic",
            intent_id=ident(11), acquired_at=NOW+60)
        put(self.db, "operation_observation", id=ident(12), intent_id=ident(11),
            kind="transport_error", evidence_bytes=b'{"sql_fixture":"timeout"}', observed_at=NOW+70)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM destination_claim")
        with self.assertRaises(sqlite3.IntegrityError):
            put(self.db, "operation_result", intent_id=ident(11), outcome="remote_match",
                object_algorithm="sha1", result_oid=oid(999), evidence_bytes=b'{}', finished_at=NOW+80)
        put(self.db, "operation_result", intent_id=ident(11), outcome="remote_match",
            object_algorithm="sha1", result_oid=oid(20), evidence_bytes=b'{}', finished_at=NOW+80)
        self.db.execute("UPDATE operation_intent SET completed_at=? WHERE id=?", (NOW+80, ident(11)))
        self.db.execute("DELETE FROM destination_claim")
        self.move("Published")
        with self.assertRaises(sqlite3.IntegrityError):
            self.move("Signing")

    def test_result_cannot_hide_oid_algorithm_or_claim_wrong_old_state(self):
        self.publication()
        self.approval()
        self.job(publish=True)
        self.intent(kind="publish", publication=8)
        with self.assertRaises(sqlite3.IntegrityError):
            put(self.db, "operation_result", intent_id=ident(11), outcome="remote_match",
                result_oid=oid(20), evidence_bytes=b'{}', finished_at=NOW+80)
        with self.assertRaises(sqlite3.IntegrityError):
            put(self.db, "operation_result", intent_id=ident(11), outcome="old_state_observed",
                object_algorithm="sha1", result_oid=oid(20), evidence_bytes=b'{}', finished_at=NOW+80)
        put(self.db, "operation_result", intent_id=ident(11), outcome="old_state_observed",
            evidence_bytes=b'{}', finished_at=NOW+80)

    def test_stale_state_compare_and_swap_cannot_advance_job(self):
        self.job()
        version = self.db.execute("SELECT row_version FROM signing_job WHERE id=?", (ident(10),)).fetchone()[0]
        self.assertEqual(self.move("Verifying", expected=version), 1)
        self.assertEqual(self.move("AwaitingPublicationApproval", expected=version), 0)
        self.assertEqual(self.db.execute("SELECT state FROM signing_job WHERE id=?", (ident(10),)).fetchone()[0], "Verifying")

    def test_intent_and_job_state_transaction_rolls_back_together(self):
        self.approval()
        self.job()
        version = self.db.execute("SELECT row_version FROM signing_job WHERE id=?", (ident(10),)).fetchone()[0]
        self.db.execute("BEGIN IMMEDIATE")
        self.intent()
        self.move("Reconciling")
        self.db.execute("ROLLBACK")
        self.assertEqual(self.db.execute("SELECT count(*) FROM operation_intent").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT state,row_version FROM signing_job").fetchone(), ("Signing", version))

    def test_audit_sequence_and_previous_hash_are_append_only(self):
        event = dict(sequence=1, event_type="contract.fixture", actor_id="fixture-owner",
                     canonical_payload=b'{}', previous_hash=ZERO_HASH, event_hash=digest(100), occurred_at=NOW)
        put(self.db, "audit_event", **event)
        for changed in [dict(sequence=3, previous_hash=digest(100), event_hash=digest(101)),
                        dict(sequence=2, previous_hash=ZERO_HASH, event_hash=digest(101))]:
            with self.assertRaises(sqlite3.IntegrityError):
                put(self.db, "audit_event", **(event | changed))
        put(self.db, "audit_event", **(event | dict(sequence=2, previous_hash=digest(100), event_hash=digest(101))))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM audit_event WHERE sequence=2")

    def test_file_reopen_retains_unknown_intent_and_writer_lock(self):
        self.publication()
        self.approval()
        self.job(publish=True)
        self.intent(kind="publish", publication=8)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.sqlite3"
            disk = connect(path)
            self.db.backup(disk)
            self.assertEqual(disk.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            disk.execute("PRAGMA synchronous=FULL")
            disk.close()
            first = connect(path)
            second = connect(path)
            try:
                self.assertIsNone(first.execute("SELECT completed_at FROM operation_intent WHERE id=?", (ident(11),)).fetchone()[0])
                first.execute("BEGIN IMMEDIATE")
                with self.assertRaises(sqlite3.OperationalError):
                    second.execute("BEGIN IMMEDIATE")
                first.execute("ROLLBACK")
                second.execute("BEGIN IMMEDIATE")
                second.execute("ROLLBACK")
            finally:
                first.close()
                second.close()


if __name__ == "__main__":
    unittest.main()
