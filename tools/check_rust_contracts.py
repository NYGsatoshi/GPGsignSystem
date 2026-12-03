#!/usr/bin/env python3
"""Compare the actual Rust CLI with independent Python contract vectors/rejections."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests/contracts'))
from canonical import ContractError, canonical_bytes, parse_strict  # noqa: E402


def run(binary, *args):
    return subprocess.run([str(binary), *map(str, args)], cwd=ROOT,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=20, check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path,
                        default=ROOT / 'target/debug' / ('gpgsign.exe' if sys.platform == 'win32' else 'gpgsign'))
    binary = parser.parse_args().binary.resolve()
    fixture_dir = ROOT / 'contracts/fixtures'
    catalog = json.loads((fixture_dir / 'digest-vectors.json').read_text(encoding='utf-8'))
    vectors = catalog['vectors'] + [
        {'document': f'{domain}-v1.json', 'canonical_document': f'{domain}-v1.canonical.json',
         'domain': domain, 'expected_digest': (fixture_dir / f'{domain}-v1.digest.txt').read_text().strip()}
        for domain in ['configuration', 'effective-policy']
    ]
    for item in vectors:
        path = fixture_dir / item['document']
        rust = run(binary, 'canonicalize', path)
        expected = (fixture_dir / item['canonical_document']).read_bytes()
        if rust.returncode != 0 or rust.stdout != expected or rust.stderr:
            raise RuntimeError(f'Rust canonical CLI mismatch: {item["document"]}')
        hashed = run(binary, 'digest', item['domain'], path)
        if hashed.returncode != 0 or hashed.stdout.decode().strip() != item['expected_digest'] or hashed.stderr:
            raise RuntimeError(f'Rust digest CLI mismatch: {item["document"]}')
    for name in ['plan-v1', 'plan-prefix-v1', 'plan-new-destination-v1']:
        result = run(binary, 'validate-plan', fixture_dir / f'{name}.json')
        if result.returncode != 0 or result.stderr:
            raise RuntimeError(f'Plan CLI rejected golden fixture: {name}')
        summary = json.loads(result.stdout)
        expected = next(v['expected_digest'] for v in vectors if v['document'] == f'{name}.json')
        if summary != {'status': 'valid_contract', 'signing_plan_digest': expected,
                       'authorized': False, 'git_objects_verified': False,
                       'signature_verified': False}:
            raise RuntimeError('CLI must not turn contract validation into authority')
    invalid = [
        b'{"x":1,"x":2}', b'{"x":1,"\\u0078":2}', b'{"x":-0}',
        b'{"x":1.0}', b'{"x":1e0}', b'{"x":NaN}', b'{"x":Infinity}',
        b'{"x":9007199254740992}', b'{"x":-9007199254740992}',
        b'\xef\xbb\xbf{}', b'{"x":"\\ud800"}', b'{"x":"\xff"}',
        '{"日本語":1}'.encode(), b'{} {}', b'{"x":}',
        b'[' * 32 + b'null' + b']' * 32,
    ]
    valid = [
        b'{"z":0,"a":"\\u0061\\/\\n"}',
        '{"emoji":"😀","text":"é"}'.encode(),
        b'[9007199254740991,-9007199254740991,true,false,null]',
        b'[' * 31 + b'null' + b']' * 31,
    ]
    with tempfile.TemporaryDirectory(prefix='gpgsign-interop-') as directory:
        path = Path(directory) / 'input.json'
        for index, data in enumerate(invalid):
            try:
                parse_strict(data)
            except ContractError:
                pass
            else:
                raise RuntimeError(f'Python oracle unexpectedly accepted negative case {index}')
            path.write_bytes(data)
            result = run(binary, 'canonicalize', path)
            if result.returncode != 3 or result.stdout or not result.stderr.startswith(b'CONTRACT_INVALID:'):
                raise RuntimeError(f'Rust CLI failed rejection case {index}')
        for index, data in enumerate(valid):
            path.write_bytes(data)
            result = run(binary, 'canonicalize', path)
            if result.returncode != 0 or result.stdout != canonical_bytes(parse_strict(data)) or result.stderr:
                raise RuntimeError(f'Rust/Python canonical mismatch in boundary case {index}')
    print(f'Rust CLI interoperability PASS: {len(vectors)} vectors, 3 plans, '
          f'{len(invalid)} rejected inputs, {len(valid)} canonical boundary cases')


if __name__ == '__main__':
    main()
