"""Exercise native verification and a fresh disposable-key signing roundtrip.

The runner's installed GnuPG is diagnostic input, not a production-qualified
distribution. Fail rather than silently skip when it is missing.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def probe_windows(executable):
    # Diagnostic fixture only. Never print provider output from a user keyring.
    import base64
    import json
    import tempfile

    fixture = json.loads(
        (ROOT / "crates/gpgsign-git/tests/fixtures/openpgp-detached-v1.json")
        .read_text(encoding="utf-8")
    )
    for mode in ("native", "slash", "home-relative", "cwd-relative"):
        with tempfile.TemporaryDirectory(prefix="gpgsign-probe-") as directory:
            home = Path(directory).resolve(strict=True)
            ring = home / "public.gpg"
            ring.write_bytes(base64.b64decode(fixture["public_export_b64"]))
            render = str if mode != "slash" else lambda path: path.as_posix()
            env = {name: render(home) for name in (
                "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME",
                "GNUPGHOME", "TMPDIR", "TMP", "TEMP",
            )}
            env.update({"PATH": render(executable.parent), "LC_ALL": "C",
                        "LANG": "C", "TZ": "UTC"})
            if "SystemRoot" in os.environ:
                env["SystemRoot"] = os.environ["SystemRoot"]
            args = [
                str(executable), "--no-options", "--homedir",
                "." if mode == "cwd-relative" else render(home),
                "--batch", "--no-tty", "--no-autostart", "--disable-dirmngr",
                "--no-auto-key-retrieve", "--no-auto-key-import", "--no-auto-key-locate",
                "--no-default-keyring", "--keyring",
                "public.gpg" if mode in ("home-relative", "cwd-relative") else render(ring),
                "--trust-model", "always", "--no-auto-check-trustdb",
                "--weak-digest", "SHA1", "--with-colons", "--with-fingerprint",
                "--with-subkey-fingerprint", "--list-keys", fixture["primary"],
            ]
            result = subprocess.run(
                args, cwd=home, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, timeout=15,
            )
            print(f"Synthetic Windows provider path probe ({mode}): exit={result.returncode}", flush=True)
            print(repr(result.stdout[:8192]), flush=True)
            print(repr(result.stderr[:8192]), flush=True)
            if mode == "cwd-relative":
                # The compatibility regression gate is mandatory. Absolute-path
                # cases are diagnostics; they may succeed with another build.
                if result.returncode != 0 or any(
                    fixture[name].encode("ascii") not in result.stdout
                    for name in ("primary", "signer")
                ):
                    raise SystemExit("Private-CWD public keyring probe failed")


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
    # Cleanup may address only the home created by the synthetic signer test.
    # Select the companion from this installation, never another PATH entry.
    companion = executable.with_name("gpgconf.exe" if os.name == "nt" else "gpgconf")
    if not companion.is_file():
        raise SystemExit("The selected GnuPG installation must provide gpgconf")
    companion = companion.resolve(strict=True)
    if companion.parent != executable.parent or companion.is_relative_to(ROOT):
        raise SystemExit("GnuPG cleanup companion must belong to the selected installation")
    companion_digest = hashlib.sha256(companion.read_bytes()).hexdigest()
    print(f"Diagnostic gpgconf executable: {companion}; sha256:{companion_digest}", flush=True)
    subprocess.run([str(companion), "--version"], check=True, timeout=15)
    if os.name == "nt":
        probe_windows(executable)
    env = os.environ.copy()
    env["GPGSIGN_TEST_GPG"] = str(executable)
    env["GPGSIGN_TEST_GPG_SHA256"] = "sha256:" + digest
    env["GPGSIGN_TEST_GPGCONF"] = str(companion)
    env["GPGSIGN_TEST_GPGCONF_SHA256"] = "sha256:" + companion_digest
    cases = [
        ("gpgsign-git", "openpgp_native", case)
        for case in (
            "native_public_only_verification",
            "native_signed_commit_verification",
            "native_plan_batch_verification",
            "native_disposable_signing_roundtrip",
            "native_aggregate_verification_evidence",
            "native_multi_entry_batch_verification",
            "native_plan_continuation_verification",
        )
    ]
    cases.append(("gpgsign-recovery", "historical_native", "native_staged_history_revalidation"))
    cases.append(("gpgsign-recovery", "historical_native", "native_rotated_history_revalidation"))
    cases.append(("gpgsign-recovery", "historical_native", "native_rotated_history_retention"))
    cases.append(("gpgsign-recovery", "historical_native", "native_persisted_recovery_pin_ownership"))
    cases.append(("gpgsign-recovery", "historical_native", "native_persisted_aggregate_mapping"))
    cases.append(("gpgsign-recovery", "historical_native", "native_persisted_continuation_mapping"))
    for package, target, case in cases:
        # Cargo can exit zero when an exact filter matches zero tests.
        # Require evidence of the named test and exactly one active success.
        result = subprocess.run(
            ["cargo", "test", "--locked", "-p", package, "--test",
             target, "--", "--ignored", "--exact",
             case, "--nocapture"],
            cwd=ROOT, env=env, check=False, timeout=180,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
        )
        print(result.stdout, end="", flush=True)
        result.check_returncode()
        if (f"test {case} ... ok" not in result.stdout
                or "test result: ok. 1 passed; 0 failed; 0 ignored;" not in result.stdout):
            raise SystemExit(f"Mandatory native test was not executed successfully: {case}")


if __name__ == "__main__":
    main()
