#!/usr/bin/env python3
"""Check Phase 0 artifacts locally. No keys, signing, pushes, or runtime claims."""
from __future__ import annotations

import importlib.metadata
import json
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tomllib
from urllib.parse import unquote

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]


def check_static():
    schemas = sorted((ROOT / 'contracts').glob('*.schema.json'))
    ids = set()
    for path in schemas:
        schema = json.loads(path.read_text(encoding='utf-8'))
        Draft202012Validator.check_schema(schema)
        if schema['$id'] in ids:
            raise ValueError(f'duplicate schema ID: {path}')
        ids.add(schema['$id'])
    # Check repository inputs, excluding ignored build/tool/cache output.
    markdown_paths = subprocess.check_output(
        ['git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z', '--', '*.md'],
        cwd=ROOT,
    ).decode('utf-8').split('\0')
    for name in sorted(set(markdown_paths) - {''}):
        path = ROOT / name
        text = path.read_text(encoding='utf-8')
        # Inline relative file links are checked offline. External references
        # and headings are not claimed to have been fetched or rendered.
        for target in re.findall(r'\[[^\]\n]+\]\(([^)\s]+)\)', text):
            if re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*:', target) or target.startswith('#'):
                continue
            local = unquote(target.split('#', 1)[0])
            if local and not (path.parent / local).resolve().exists():
                raise ValueError(f'broken relative link: {path.relative_to(ROOT)} -> {target}')
    for file, prefix, count in [
        ('specs/decisions/0001-owner-baseline.md', 'J', 50),
        ('specs/01-product-architecture.md', 'DP-', 12),
        ('specs/02-git-protocol.md', 'INV-', 10),
        ('specs/07-acceptance.md', 'AT-', 30),
        ('specs/07-acceptance.md', 'ST-', 18),
    ]:
        actual = re.findall(r'^\| (' + re.escape(prefix) + r'\d+) \|', (ROOT / file).read_text(), re.M)
        expected = [f'{prefix}{i:02d}' for i in range(1, count + 1)]
        if actual != expected:
            raise ValueError(f'missing/duplicate/reordered baseline IDs in {file}')
    toolchain = tomllib.loads((ROOT / 'rust-toolchain.toml').read_text())
    if toolchain['toolchain']['channel'] != '1.100.1':
        raise ValueError('toolchain pin changed: update the qualification contract deliberately')
    print(f'Static checks: {len(schemas)} schemas, relative links, baseline IDs, toolchain pin PASS', flush=True)


def main():
    if sys.version_info < (3, 12):
        raise RuntimeError('Python 3.12 or later is required for the reference checker')
    print(f'Python {sys.version.split()[0]}; SQLite {sqlite3.sqlite_version}; '
          f'jsonschema {importlib.metadata.version("jsonschema")}; '
          f'PyYAML {importlib.metadata.version("PyYAML")}', flush=True)
    check_static()
    subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s',
                    'tests/contracts', '-p', 'test_*.py', '-v'], cwd=ROOT, check=True)
    node = shutil.which('node')
    if node is None:
        raise RuntimeError('Node is required for the independent digest-vector check')
    node_version = subprocess.check_output([node, '--version'], text=True).strip()
    if not re.fullmatch(r'v\d+\.\d+\.\d+', node_version) or int(node_version[1:].split('.')[0]) < 22:
        raise RuntimeError('Node 22 or later is required for the independent check')
    print(f'Independent checker runtime: Node {node_version}', flush=True)
    subprocess.run([node, 'tools/check-digests.mjs'], cwd=ROOT, check=True)
    subprocess.run(['git', 'diff', '--check'], cwd=ROOT, check=True)
    subprocess.run(['git', 'diff', '--cached', '--check'], cwd=ROOT, check=True)
    print('PHASE 0 CONTRACT CHECKS PASS. No daemon/OS/GPG/runtime acceptance claimed.', flush=True)


if __name__ == '__main__':
    main()
