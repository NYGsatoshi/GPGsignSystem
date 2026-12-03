"""Regenerate synthetic pause vectors with the independent Phase 0 Python oracle.

Run from any directory. This script does not execute Rust, access live storage,
or provide physical durability or signer qualification.
"""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests" / "contracts"))
from canonical import canonical_bytes, digest, schema_validate  # noqa: E402


def vectors():
    previous_hash = "sha256:" + "0" * 64
    events = []
    cases = [
        ("synthetic-owner", "11111111-1111-4111-8111-111111111111",
         "Synthetic maintenance", 1796256000),
        ("synthetic-管理者", "22222222-2222-4222-8222-222222222222",
         'Review "quoted"\nline\\slash\u0000 🦀e\u0301', 1796256001),
    ]
    for revision, (actor, operation_id, reason, now) in enumerate(cases):
        request = {
            "method": "service.pause",
            "params": {"scope": "all", "reason": reason},
            "expected_state_revision": revision,
        }
        request_digest = digest(request, "ipc-request")
        payload = {
            "contract_version": 1,
            "operation_id": operation_id,
            "request": request,
            "request_digest": request_digest,
            "state_revision": revision + 1,
        }
        response = {
            "kind": "operation",
            "operation_id": operation_id,
            "status": "completed",
            "resource_id": None,
            "job_id": None,
            "state_revision": revision + 1,
        }
        # Transport correlation is synthetic and deliberately excluded from
        # the durable request fingerprint and semantic result.
        correlation = {
            "version": 1,
            "request_id": "33333333-3333-4333-8333-333333333333",
            "session_id": "44444444-4444-4444-8444-444444444444",
        }
        schema_validate({
            **correlation,
            "type": "request",
            "operation_id": operation_id,
            **request,
        }, "ipc.schema.json")
        schema_validate({
            **correlation,
            "type": "success",
            "result": response,
        }, "ipc.schema.json")
        envelope = {
            "contract_version": 1,
            "sequence": revision + 1,
            "event_type": "service.paused",
            "actor_id": actor,
            "job_id": None,
            "payload_b64": base64.b64encode(canonical_bytes(payload)).decode("ascii"),
            "previous_hash": previous_hash,
            "occurred_at": now,
        }
        event_hash = digest(envelope, "audit-event")
        events.append({
            "actor_id": actor,
            "operation_id": operation_id,
            "reason": reason,
            "expected_state_revision": revision,
            "occurred_at": now,
            "canonical_request": canonical_bytes(request).decode("utf-8"),
            "request_digest": request_digest,
            "canonical_response": canonical_bytes(response).decode("utf-8"),
            "canonical_payload": canonical_bytes(payload).decode("utf-8"),
            "canonical_envelope": canonical_bytes(envelope).decode("utf-8"),
            "previous_hash": previous_hash,
            "event_hash": event_hash,
        })
        previous_hash = event_hash
    return {
        "oracle": "tests/contracts/canonical.py; Python hashlib.sha256",
        "contract_version": 1,
        "events": events,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true",
        help="check committed vectors without rewriting them",
    )
    arguments = parser.parse_args()
    destination = Path(__file__).with_name("pause-v1.json")
    generated = (json.dumps(vectors(), ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if arguments.check:
        if not destination.is_file() or destination.read_bytes() != generated:
            print("FAIL: pause-v1.json differs from the Python oracle", file=sys.stderr)
            sys.exit(1)
        print("PASS: 2 pause vectors match the Python oracle and IPC schema")
    else:
        destination.write_bytes(generated)
        print("WROTE: 2 pause vectors validated against the IPC schema")
