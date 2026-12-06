#!/usr/bin/env python3
"""Compare the offline Rust configuration CLI with the independent Python oracle."""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests/contracts'))
from canonical import ContractError, canonical_bytes, digest  # noqa: E402
from config_reference import ConfigError, normalize, validate_effective_policy  # noqa: E402


def run(binary, command, path):
    return subprocess.run([str(binary), command, str(path)], cwd=ROOT,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=20, check=False)


def summary(result, expected):
    if result.returncode != 0 or result.stderr or json.loads(result.stdout) != expected:
        raise RuntimeError('CLI result changed or validation claimed live authority')


def rejected(binary, command, path, status=3):
    result = run(binary, command, path)
    prefix = b'CONTRACT_INVALID:' if status == 3 else b'INPUT_TOO_LARGE:'
    if result.returncode != status or result.stdout or not result.stderr.startswith(prefix):
        raise RuntimeError(f'CLI failed a {command} rejection case')
    if b'PRIVATE_INPUT_MARKER' in result.stderr or b'PRIVATE_VALUE_MARKER' in result.stderr:
        raise RuntimeError('CLI echoed untrusted input or its path')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=ROOT / 'target/debug' /
                        ('gpgsign.exe' if sys.platform == 'win32' else 'gpgsign'))
    binary = parser.parse_args().binary.resolve()
    directory = ROOT / 'crates/gpgsign-config/tests/fixtures'
    corpus = json.loads((directory / 'configuration-policy-v1.json').read_text(encoding='utf-8'))
    policy_rejections = []
    # Negative gate mutations use the fixed manual baseline, not corpus order.
    policy = json.loads((ROOT / 'contracts/fixtures/effective-policy-v1.json').read_text(encoding='utf-8'))
    for field, invalid in [
        ('enrolled', False), ('signing_gate', 'automatic'),
        ('publication_gate', 'automatic'), ('pending_manual_hold', False),
        ('dco_mode', 'ExternalPolicy'), ('history_rewrite', 'AllowControlledRewrite'),
        ('author_policy', 'rewrite'), ('approval_expiration_seconds', 59),
        ('revision_id', '00000000-0000-0000-0000-000000000000'),
    ]:
        value = deepcopy(policy)
        value[field] = invalid
        policy_rejections.append(value)
    strict_rejections = [
        b'{"PRIVATE_VALUE_MARKER":1,"PRIVATE_VALUE_MARKER":2}',
        b'{"version":1,"\\u0076ersion":1}', b'\xef\xbb\xbf{}',
        b'{"x":1.0}', b'{"x":-0}', b'{"x":"\\ud800"}', b'{"x":"\xff"}',
        b'version: 1\nPRIVATE_VALUE_MARKER: true\n', b'{} {}',
    ]
    with tempfile.TemporaryDirectory(prefix='gpgsign-config-interop-') as temporary:
        path = Path(temporary) / 'PRIVATE_INPUT_MARKER.json'
        for item in corpus['configurations']:
            value = normalize(item['input'])
            expected = canonical_bytes(value)
            expected_digest = digest(value, 'configuration')
            if expected != item['canonical'].encode('utf-8') or expected_digest != item['digest']:
                raise RuntimeError('Configuration corpus is stale against the independent oracle')
            path.write_bytes(json.dumps(item['input'], ensure_ascii=False).encode('utf-8'))
            normalized = run(binary, 'normalize-config', path)
            if normalized.returncode != 0 or normalized.stderr or normalized.stdout != expected:
                raise RuntimeError(f'Configuration normalization mismatch: {item["name"]}')
            summary(run(binary, 'validate-config', path), {
                'status': 'valid_contract', 'configuration_digest': expected_digest,
                'activated': False, 'authorized': False,
                'endpoint_identity_verified': False, 'signing_key_verified': False,
            })
            path.write_bytes(normalized.stdout)
            repeated = run(binary, 'normalize-config', path)
            if repeated.returncode != 0 or repeated.stderr or repeated.stdout != expected:
                raise RuntimeError('Configuration normalization was not idempotent')
        for item in corpus['policies']:
            validate_effective_policy(item['input'])
            expected_digest = digest(item['input'], 'effective-policy')
            if expected_digest != item['digest']:
                raise RuntimeError('Policy corpus is stale against the independent oracle')
            path.write_bytes(json.dumps(item['input'], ensure_ascii=False).encode('utf-8'))
            summary(run(binary, 'validate-policy', path), {
                'status': 'valid_contract', 'effective_policy_digest': expected_digest,
                'authorized': False, 'enrollment_verified': False,
                'automatic_scope_verified': False,
            })
        for item in corpus['rejected_configurations']:
            path.write_bytes(json.dumps(item['input'], ensure_ascii=False).encode('utf-8'))
            for command in ['validate-config', 'normalize-config']:
                rejected(binary, command, path)
        for value in policy_rejections:
            try:
                validate_effective_policy(value)
            except (ConfigError, ContractError):
                pass
            else:
                raise RuntimeError('Independent oracle unexpectedly accepted a policy rejection')
            path.write_bytes(json.dumps(value).encode('utf-8'))
            rejected(binary, 'validate-policy', path)
        for value in strict_rejections:
            path.write_bytes(value)
            for command in ['validate-config', 'normalize-config', 'validate-policy']:
                rejected(binary, command, path)
        path.write_bytes(b' ' * (1024 * 1024 - 1) + b'{}')
        for command in ['validate-config', 'normalize-config', 'validate-policy']:
            rejected(binary, command, path, status=4)
    print(f'Rust configuration CLI interoperability PASS: '
          f'{len(corpus["configurations"])} configurations, {len(corpus["policies"])} policies, '
          f'{len(corpus["rejected_configurations"])} configuration rejections, '
          f'{len(policy_rejections)} policy rejections, {len(strict_rejections)} strict JSON cases, '
          '3 bounded-input checks; no live authority')


if __name__ == '__main__':
    main()
