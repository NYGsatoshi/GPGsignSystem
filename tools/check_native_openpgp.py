"""Exercise the native provider adapter with the committed public-only vector.

The runner's installed GnuPG is diagnostic input, not a production-qualified
distribution. Fail rather than silently skip when it is missing.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    executable = shutil.which("gpg")
    if executable is None and os.name == "nt":
        git = shutil.which("git")
        if git is not None:
            for parent in Path(git).resolve().parents:
                candidate = parent / "usr" / "bin" / "gpg.exe"
                if candidate.is_file():
                    executable = str(candidate)
                    break
    if executable is None:
        raise SystemExit("Native diagnostic GnuPG is required")
    executable = Path(executable).resolve(strict=True)
    if executable.is_relative_to(ROOT):
        raise SystemExit("Repository-controlled GnuPG is not admitted")
    digest = hashlib.sha256(executable.read_bytes()).hexdigest()
    print(f"Diagnostic GnuPG executable: {executable}; sha256:{digest}", flush=True)
    subprocess.run([str(executable), "--version"], check=True, timeout=15)
    env = os.environ.copy()
    env["GPGSIGN_TEST_GPG"] = str(executable)
    env["GPGSIGN_TEST_GPG_SHA256"] = "sha256:" + digest
    subprocess.run(
        ["cargo", "test", "--locked", "-p", "gpgsign-git", "--test",
         "openpgp_native", "--", "--ignored", "--exact",
         "native_public_only_verification", "--nocapture"],
        cwd=ROOT, env=env, check=True, timeout=180,
    )


if __name__ == "__main__":
    main()
