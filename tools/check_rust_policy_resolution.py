#!/usr/bin/env python3
"""Check the actual Rust resolver CLI against independent Python derivations."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests/contracts'))
from canonical import canonical_bytes, digest  # noqa: E402
from policy_resolution_reference import resolve  # noqa: E402


def run(binary, configuration, context):
    return subprocess.run([str(binary), 'resolve-policy', str(configuration), str(context)],
                          cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=20, check=False)


def rejected(result, code):
    prefix = b'CONTRACT_INVALID:' if code == 3 else b'INPUT_TOO_LARGE:'
    if result.returncode != code or result.stdout or not result.stderr.startswith(prefix):
        raise RuntimeError('Resolver CLI did not refuse an invalid or oversized input')
    if b'PRIVATE_INPUT_MARKER' in result.stderr or b'PRIVATE_VALUE_MARKER' in result.stderr:
        raise RuntimeError('Resolver CLI echoed input contents or a path')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=ROOT / 'target/debug' /
                        ('gpgsign.exe' if sys.platform == 'win32' else 'gpgsign'))
    binary = parser.parse_args().binary.resolve()
    corpus_path = ROOT / 'crates/gpgsign-config/tests/fixtures/policy-resolution-v1.json'
    corpus = json.loads(corpus_path.read_text(encoding='utf-8'))
    strict_cases = [
        b'{"PRIVATE_VALUE_MARKER":1,"PRIVATE_VALUE_MARKER":2}',
        b'{"contract_version":1,"\\u0063ontract_version":1}',
        b'\xef\xbb\xbf{}', b'{"x":1.0}', b'{"x":-0}',
        b'{"x":"\\ud800"}', b'{"x":"\xff"}', b'{} {}',
        b'contract_version: 1\nPRIVATE_VALUE_MARKER: true\n',
    ]
    with tempfile.TemporaryDirectory(prefix='gpgsign-resolution-interop-') as directory:
        configuration_path = Path(directory) / 'PRIVATE_INPUT_MARKER_config.json'
        context_path = Path(directory) / 'PRIVATE_INPUT_MARKER_context.json'

        def write(value, path):
            path.write_bytes(json.dumps(value, ensure_ascii=False).encode('utf-8'))

        for item in corpus['accepted']:
            policy = resolve(item['configuration'], item['context'])
            expected_digest = digest(policy, 'effective-policy')
            if canonical_bytes(policy) != item['canonical'].encode('utf-8') or expected_digest != item['digest']:
                raise RuntimeError('Policy resolution corpus is stale against its independent oracle')
            write(item['configuration'], configuration_path)
            write(item['context'], context_path)
            result = run(binary, configuration_path, context_path)
            expected = {
                'status': 'resolved_contract',
                'configuration_digest': item['context']['configuration_digest'],
                'effective_policy_digest': expected_digest,
                'effective_policy': policy, 'resolution_context': item['context'],
                'activated': False, 'authorized': False, 'registry_verified': False,
            }
            if result.returncode or result.stderr or json.loads(result.stdout) != expected:
                raise RuntimeError(f'Resolver CLI differs from the independent derivation: {item["name"]}')
        for item in corpus['rejected']:
            write(item['configuration'], configuration_path)
            write(item['context'], context_path)
            rejected(run(binary, configuration_path, context_path), 3)
        baseline = corpus['accepted'][0]
        write(baseline['configuration'], configuration_path)
        for value in strict_cases:
            context_path.write_bytes(value)
            rejected(run(binary, configuration_path, context_path), 3)
        for path, other_value, other_path in [
            (configuration_path, baseline['context'], context_path),
            (context_path, baseline['configuration'], configuration_path),
        ]:
            write(other_value, other_path)
            path.write_bytes(b' ' * (1024 * 1024 - 1) + b'{}')
            rejected(run(binary, configuration_path, context_path), 4)
    print(f'Rust policy resolution CLI interoperability PASS: {len(corpus["accepted"])} derivations, '
          f'{len(corpus["rejected"])} semantic rejections, {len(strict_cases)} strict JSON cases, '
          '2 operand-size checks; retained provenance and no live authority')


if __name__ == '__main__':
    main()
