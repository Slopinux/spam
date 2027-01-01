#!/usr/bin/env python3
"""Verify that the standalone `spam` package installs all required licence
notices byte-for-byte (D-294, Slopinux/slopinux#641):
  - share/licenses/spam/LICENSE               (Slopinux MIT)
  - share/licenses/spam/rust/LICENSE-MIT      (Rust 1.96.0 core/alloc)
  - share/licenses/spam/rust/Unicode-3.0.txt  (Rust 1.96.0 Unicode tables)

Also verifies that the pinned SDK Rust version matches the reviewed texts,
that `make -n release` passes all three `--files` arguments to `release.py
prepare`, and that missing or altered notices fail verification.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
BUILD = Path(sys.argv[1]).resolve()
VERSION = sys.argv[2]
SPAM = BUILD / "bin/spam"
SCRATCH = BUILD / "test/spam-licence"

PINNED_RUST_VERSION = "1.96.0"
NOTICES = (
    (
        "share/licenses/spam/LICENSE",
        "LICENSE",
        "8eea7b35a32de2f18196881d06dd1ba0a2f2aa1b35a076a6f94ce5ff2d1210c7",
        "MIT License",
    ),
    (
        "share/licenses/spam/rust/LICENSE-MIT",
        "licenses/rust/LICENSE-MIT",
        "b71bd43a069ca0641a9ecfe585ca7b3c53b5cc1608f8b68321168698e28b5ea1",
        "The Rust Project Contributors",
    ),
    (
        "share/licenses/spam/rust/Unicode-3.0.txt",
        "licenses/rust/Unicode-3.0.txt",
        "f5062c9a188d81dfe66b56db4182dcf9e4b17c0d9b0d311a8e20b3a1b075c443",
        "UNICODE LICENSE V3",
    ),
)
ROLES = ("root", "targets", "snapshot", "timestamp")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_installed_notices(tree: Path, expected: dict[str, bytes]) -> None:
    """Verify every required licence file is installed under `tree` with mode
    0644 and exact byte-for-byte contents. Raises ValueError on any mismatch."""
    for place, want in expected.items():
        target = tree / place
        if not target.exists():
            raise ValueError(f"missing installed licence notice: {place}")
        st = target.stat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"installed licence notice is not a regular file: {place}")
        if stat.S_IMODE(st.st_mode) != 0o644:
            raise ValueError(f"installed licence notice has mode {stat.S_IMODE(st.st_mode):04o}, not 0644: {place}")
        got = target.read_bytes()
        if got != want:
            raise ValueError(f"installed licence notice differs from source: {place}")


def check_toolchain_pin() -> None:
    toolchain = (ROOT / "sdk/toolchain.mk").read_text()
    m = re.search(r"^RUST_VERSION\s*:?=\s*(\S+)", toolchain, re.M)
    assert m is not None, "sdk/toolchain.mk has no RUST_VERSION"
    assert m.group(1) == PINNED_RUST_VERSION, (
        f"sdk/toolchain.mk pins Rust {m.group(1)}, not {PINNED_RUST_VERSION}: "
        "review licenses/rust/ against the new toolchain before updating PINNED_RUST_VERSION"
    )


def check_release_rule_files() -> list[str]:
    """Verify `make -n release` passes all three licence `--files` entries to
    `release.py prepare`, and return the exact `PLACE=FILE` arguments."""
    env = {k: v for k, v in os.environ.items() if k not in ("MAKEFLAGS", "MFLAGS", "BUILD")}
    r = subprocess.run(
        ["make", "--no-print-directory", "-n", "release"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60, check=True,
    )
    prepare_lines = [line for line in r.stdout.splitlines() if "release.py prepare recipe" in line and "build/release" in line]
    assert len(prepare_lines) == 1, f"unexpected release prepare lines: {prepare_lines}"
    tokens = shlex.split(prepare_lines[0])
    assert "--files" in tokens, f"release prepare rule omits --files: {prepare_lines[0]}"
    files_arg = []
    idx = tokens.index("--files") + 1
    while idx < len(tokens) and not tokens[idx].startswith("--"):
        files_arg.append(tokens[idx])
        idx += 1
    want = [f"{place}={src}" for place, src, _, _ in NOTICES]
    assert files_arg == want, f"release --files mismatch: got {files_arg}, want {want}"
    return files_arg


def run_spam(scratch: Path, *args: str) -> dict:
    r = subprocess.run(
        [str(SPAM), *args, "--json"],
        cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120,
        env={"HOME": str(scratch), "PATH": "/usr/bin:/bin"},
    )
    assert r.returncode == 0, f"spam {args} failed:\n{r.stdout}\n{r.stderr}"
    return json.loads(r.stdout)


def main() -> int:
    check_toolchain_pin()

    expected: dict[str, bytes] = {}
    for place, src_rel, want_hash, heading in NOTICES:
        src = ROOT / src_rel
        assert src.is_file() and not src.is_symlink(), f"bad licence source: {src_rel}"
        data = src.read_bytes()
        assert sha256(data) == want_hash, f"{src_rel} SHA-256 {sha256(data)} != {want_hash}"
        assert heading in data.decode(), f"{src_rel} missing expected heading {heading!r}"
        expected[place] = data

    files_arg = check_release_rule_files()

    if SCRATCH.exists():
        shutil.rmtree(SCRATCH)
    SCRATCH.mkdir(parents=True, mode=0o700)

    rel_out = SCRATCH / "release"
    rel_out_arg = os.path.relpath(rel_out, ROOT)
    bin_arg = os.path.relpath(SPAM, ROOT)
    subprocess.run(
        [
            sys.executable, str(ROOT / "sdk/release.py"),
            "prepare", "recipe", VERSION, rel_out_arg,
            "--programs", f"bin/spam={bin_arg}",
            "--files", *files_arg,
        ],
        cwd=ROOT, check=True, capture_output=True, text=True, timeout=60,
    )

    # Confirm SHA256SUMS includes all three licence files.
    sums_text = (rel_out / "SHA256SUMS").read_text()
    for place in expected:
        assert f"  tree/payload/{place}\n" in sums_text, f"SHA256SUMS missing {place}"

    # Sign, publish, and install into an isolated state using the built `spam`.
    keys = SCRATCH / "keys"
    repo = SCRATCH / "repo"
    signed = SCRATCH / "signed"
    state = SCRATCH / "state"
    keys.mkdir(mode=0o700)
    signed.mkdir(mode=0o700)
    for k in ("package", *ROLES):
        run_spam(SCRATCH, "key", "generate", str(keys / k))
    expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400))
    signing = {r: ("--expires", f"{r}={expires}", "--signing-key", str(keys / r)) for r in ROLES}
    anchor = run_spam(
        SCRATCH, "repo", "create", str(repo), "--name", "trial",
        *(w for r in ROLES for w in ("--role-key", f"{r}={keys / r}.pub", *signing[r])),
    )["root_sha256"]
    pkg = run_spam(
        SCRATCH, "package", str(rel_out / "tree"),
        "--sign-key", str(keys / "package"), "--output", str(signed),
    )["package"]
    run_spam(
        SCRATCH, "repo", "publish", str(repo), pkg,
        "--root-sha256", anchor, "--publisher-key", str(keys / "package.pub"),
        *(w for r in ROLES[1:] for w in signing[r]),
    )
    run_spam(SCRATCH, "repo", "add", "trial", str(repo), "--root-sha256", anchor, "--root", str(state))
    run_spam(SCRATCH, "install", "spam", "--root", str(state))
    run_spam(SCRATCH, "verify", "spam", "--root", str(state))

    installed_tree = state / "profiles/default/current/tree"
    verify_installed_notices(installed_tree, expected)

    # Negative tests: missing or altered notice MUST fail verification.
    neg_count = 0
    for place in expected:
        probe = SCRATCH / f"neg-{neg_count}"
        shutil.copytree(installed_tree, probe, symlinks=False)
        (probe / place).unlink()
        try:
            verify_installed_notices(probe, expected)
        except ValueError as err:
            assert place in str(err) and "missing" in str(err), err
        else:
            raise AssertionError(f"missing {place} was not rejected")
        neg_count += 1

        probe2 = SCRATCH / f"neg-{neg_count}"
        shutil.copytree(installed_tree, probe2, symlinks=False)
        orig = (probe2 / place).read_bytes()
        (probe2 / place).write_bytes(orig[:-1] + bytes([orig[-1] ^ 0x01]))
        try:
            verify_installed_notices(probe2, expected)
        except ValueError as err:
            assert place in str(err) and "differs" in str(err), err
        else:
            raise AssertionError(f"modified {place} was not rejected")
        neg_count += 1

    print(f"spam-licence-test: PASS (3 installed notices verified byte-for-byte, {neg_count} negative checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
