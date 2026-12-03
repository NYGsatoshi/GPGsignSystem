#!/usr/bin/env python3
"""Synthetic Windows Git path-spelling diagnostic, not product acceptance."""
from __future__ import annotations

import json
import ntpath
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

OUTPUT_BYTES = 4096
TIMEOUT_SECONDS = 15
VERBATIM_PREFIX = "\\\\?\\"


def ordinary_path(path: Path) -> str:
    """Only render the local drive paths used by this synthetic diagnostic."""
    text = str(path)
    if text.startswith(VERBATIM_PREFIX):
        text = text[len(VERBATIM_PREFIX):]
    drive, tail = ntpath.splitdrive(text)
    if not re.fullmatch(r"[A-Za-z]:", drive) or not tail.startswith("\\"):
        raise SystemExit("PROBE_PATH_UNSUPPORTED: a local absolute drive path is required")
    if len(text) >= 240:
        raise SystemExit("PROBE_PATH_UNSUPPORTED: use a short local temporary directory")
    return text


def find_git() -> Path:
    # Search explicit absolute PATH entries only, never implicit current-directory
    # lookup, shell aliases, batch files, or an expanded replacement PATH.
    for entry in os.get_exec_path():
        directory = Path(entry)
        if entry and directory.is_absolute():
            candidate = directory / "git.exe"
            if candidate.is_file():
                return Path(ordinary_path(candidate.resolve(strict=True)))
    raise SystemExit("PROBE_GIT_MISSING: no git.exe found in absolute PATH entries")


def excerpt(stream) -> tuple[str, bool]:
    stream.seek(0)
    data = stream.read(OUTPUT_BYTES + 1)
    return data[:OUTPUT_BYTES].decode("utf-8", errors="backslashreplace"), len(data) > OUTPUT_BYTES


def probe(git: Path, control: Path, verbatim: bool, system_root: str) -> dict:
    def spelling(path: Path) -> str:
        ordinary = ordinary_path(path)
        return VERBATIM_PREFIX + ordinary if verbatim else ordinary

    empty = control / "empty"
    destination = control / "objects.git"
    environment = {
        "SystemRoot": system_root,
        "PATH": str(git.parent),
        "HOME": spelling(control),
        "USERPROFILE": spelling(control),
        "XDG_CONFIG_HOME": spelling(control),
        "TMP": spelling(control / "temp"),
        "TEMP": spelling(control / "temp"),
        "TMPDIR": spelling(control / "temp"),
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_CONFIG_SYSTEM": spelling(control / "empty-config"),
        "GIT_CONFIG_GLOBAL": spelling(control / "empty-config"),
        "GIT_EXEC_PATH": spelling(empty),
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GCM_INTERACTIVE": "Never",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_PAGER": "",
        "GIT_DEFAULT_HASH": "sha1",
    }
    command = [
        str(git), "--no-pager",
        "-c", f"core.hooksPath={spelling(empty)}",
        "-c", "core.fsmonitor=false",
        "-c", "gc.auto=0",
        "-c", "maintenance.auto=false",
        "-c", "credential.helper=",
        "-c", "protocol.allow=never",
        "init", "--bare", "--object-format=sha1", "--initial-branch=main",
        f"--template={spelling(empty)}", "--", spelling(destination),
    ]
    # Files avoid unbounded in-memory capture and pipe-drain dependencies. Only
    # bounded excerpts of this known Git builtin's synthetic output are reported.
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        status = None
        failure = None
        try:
            result = subprocess.run(
                command, cwd=ordinary_path(control), env=environment,
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                timeout=TIMEOUT_SECONDS, check=False,
            )
            status = result.returncode
        except subprocess.TimeoutExpired:
            failure = "timeout"
        except OSError:
            failure = "process_start_failed"
        stdout_text, stdout_truncated = excerpt(stdout)
        stderr_text, stderr_truncated = excerpt(stderr)
    return {
        "spelling": "verbatim" if verbatim else "ordinary",
        "returncode": status,
        "failure": failure,
        "stdout": stdout_text,
        "stdout_truncated": stdout_truncated,
        "stderr": stderr_text,
        "stderr_truncated": stderr_truncated,
    }


def main() -> None:
    if sys.platform != "win32":
        raise SystemExit("WINDOWS_ONLY: this diagnostic requires a Windows runtime")
    system_root = os.environ.get("SystemRoot")
    if not system_root:
        raise SystemExit("PROBE_ENVIRONMENT_INVALID: SystemRoot is required")
    git = find_git()
    print(json.dumps({
        "diagnostic": "Synthetic Git path spelling; not product acceptance",
        "git_executable": str(git),
    }, ensure_ascii=True), flush=True)
    with tempfile.TemporaryDirectory(prefix="gpgsign-git-path-probe-") as directory:
        control = Path(ordinary_path(Path(directory).resolve(strict=True)))
        (control / "empty").mkdir()
        (control / "temp").mkdir()
        (control / "empty-config").write_bytes(b"")
        ordinary = probe(git, control, False, system_root)
        print(json.dumps(ordinary, ensure_ascii=True), flush=True)
        # Remove only the synthetic destination created in this private tempdir,
        # so both trials use precisely the same fresh target and control files.
        destination = control / "objects.git"
        if destination.exists():
            shutil.rmtree(destination)
        verbatim = probe(git, control, True, system_root)
        print(json.dumps(verbatim, ensure_ascii=True), flush=True)
    if ordinary["failure"] is not None or ordinary["returncode"] != 0:
        raise SystemExit("PROBE_BASELINE_FAILED: ordinary-path Git init did not succeed")
    print("Diagnostic completed; verbatim-path success or failure is observational.")


if __name__ == "__main__":
    main()
