#!/usr/bin/env python3
"""Install the pinned upstream Linux CI checker after verifying its archive hash."""
from __future__ import annotations

import argparse
import hashlib
import io
from pathlib import Path
import platform
import tarfile
from urllib.request import urlopen

VERSION = '0.22.2'
ARCHIVE_SHA256 = '9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf'
URL = (f'https://github.com/EmbarkStudios/cargo-deny/releases/download/{VERSION}/'
       f'cargo-deny-{VERSION}-x86_64-unknown-linux-musl.tar.gz')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    if platform.system() != 'Linux' or platform.machine() not in {'x86_64', 'AMD64'}:
        raise SystemExit('This pinned installer supports the Linux x86_64 audit job only')
    with urlopen(URL, timeout=60) as response:
        archive = response.read(128 * 1024 * 1024 + 1)
    if hashlib.sha256(archive).hexdigest() != ARCHIVE_SHA256:
        raise SystemExit('cargo-deny archive checksum mismatch')
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as package:
        entries = [m for m in package.getmembers()
                   if m.isfile() and m.name.split('/')[-1] == 'cargo-deny']
        if len(entries) != 1:
            raise SystemExit('Expected exactly one regular cargo-deny executable')
        source = package.extractfile(entries[0])
        if source is None:
            raise SystemExit('Missing cargo-deny executable')
        with source:
            binary = source.read(64 * 1024 * 1024 + 1)
        if len(binary) > 64 * 1024 * 1024:
            raise SystemExit('cargo-deny executable exceeds the installer limit')
    args.destination.parent.mkdir(parents=True, exist_ok=True)
    args.destination.write_bytes(binary)
    args.destination.chmod(0o755)
    print(f'Installed cargo-deny {VERSION}; verified archive sha256:{ARCHIVE_SHA256}')


if __name__ == '__main__':
    main()
